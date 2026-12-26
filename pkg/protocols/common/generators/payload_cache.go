package generators

import (
	"container/list"
	"os"
	"sync"
	"time"
)

const (
	// defaultPayloadCacheBytes bounds the payload text a scan keeps in memory.
	// Every template that names the same wordlist reads it once and shares the
	// lines; the bound stops that sharing from growing with the scan.
	defaultPayloadCacheBytes int64 = 256 << 20

	// maxPayloadLineSize is the longest line a payload file may contain. A
	// longer line stops the read with an error that names the file, instead of
	// the scanner's bare "token too long".
	maxPayloadLineSize = 16 << 20

	// lineTerminatorBytes is the room the scanner needs past a line to find
	// its terminator, so a line of exactly maxPayloadLineSize still reads.
	lineTerminatorBytes = 2

	// lineHeaderBytes is what a line costs beyond its text: the slice that
	// holds the lines keeps a string header per line, 16 bytes on every
	// platform nuclei builds for.
	lineHeaderBytes int64 = 16
)

// payloadFileEntry is one payload file's lines, together with the file state
// they were read from.
type payloadFileEntry struct {
	key      string
	lines    []string
	bytes    int64
	modTime  time.Time
	fileSize int64
	elem     *list.Element
}

// payloadFileCache keeps the lines of payload files keyed by the path the
// helper file loader resolves, so a wordlist named by many templates is held
// once instead of once per template. A cached copy is handed out only while
// the file's size and modification time still match the ones it was read from.
type payloadFileCache struct {
	mu       sync.Mutex
	maxBytes int64
	bytes    int64
	entries  map[string]*payloadFileEntry
	order    *list.List
	hits     int
	misses   int
}

// payloadFiles is the cache shared by every payload generator in the process.
var payloadFiles = newPayloadFileCache(defaultPayloadCacheBytes)

func newPayloadFileCache(maxBytes int64) *payloadFileCache {
	return &payloadFileCache{
		maxBytes: maxBytes,
		entries:  make(map[string]*payloadFileEntry),
		order:    list.New(),
	}
}

// budget returns the number of payload bytes the cache may hold.
func (c *payloadFileCache) budget() int64 {
	return c.maxBytes
}

// get returns the lines of a cached file when the file still looks the way it
// did when it was read.
func (c *payloadFileCache) get(key string, info os.FileInfo) ([]string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	entry, ok := c.entries[key]
	if !ok {
		c.misses++
		return nil, false
	}
	if entry.fileSize != info.Size() || !entry.modTime.Equal(info.ModTime()) {
		c.removeLocked(entry)
		c.misses++
		return nil, false
	}
	c.order.MoveToFront(entry.elem)
	c.hits++
	return entry.lines, true
}

// put stores the lines of a file and evicts the least recently used entries
// until the cache is back within its budget. A file larger than the whole
// budget is not stored at all, so one big wordlist cannot flush the cache.
func (c *payloadFileCache) put(key string, info os.FileInfo, lines []string) {
	if len(lines) == 0 {
		return
	}
	size := int64(len(lines)) * lineHeaderBytes
	for _, line := range lines {
		size += int64(len(line))
	}
	if size == 0 || size > c.maxBytes {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if existing, ok := c.entries[key]; ok {
		c.removeLocked(existing)
	}
	entry := &payloadFileEntry{
		key:      key,
		lines:    lines,
		bytes:    size,
		modTime:  info.ModTime(),
		fileSize: info.Size(),
	}
	entry.elem = c.order.PushFront(entry)
	c.entries[key] = entry
	c.bytes += size

	for c.bytes > c.maxBytes {
		oldest, ok := c.order.Back().Value.(*payloadFileEntry)
		if !ok {
			break
		}
		c.removeLocked(oldest)
	}
}

// removeLocked drops an entry from the map, the recency list and the byte
// count. The caller holds the cache lock.
func (c *payloadFileCache) removeLocked(entry *payloadFileEntry) {
	delete(c.entries, entry.key)
	c.order.Remove(entry.elem)
	c.bytes -= entry.bytes
}

// stats reports the cache hits and misses so a caller can check that a second
// read of the same file was served from memory.
func (c *payloadFileCache) stats() (hits, misses int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses
}

// size returns the number of payload bytes the cache holds.
func (c *payloadFileCache) size() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bytes
}

// count returns the number of files the cache holds.
func (c *payloadFileCache) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
