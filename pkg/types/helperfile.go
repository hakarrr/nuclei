package types

import (
	"path/filepath"
)

// ResolveHelperFilePath returns the absolute path the default helper file
// loader opens for helperFile, and whether that path identifies the file's
// content.
//
// It answers false when a custom LoadHelperFileFunction is set, because its
// content is not the file on disk, and when the sandbox rules refuse the file:
// the loader's own error is then the one the caller should report.
func (options *Options) ResolveHelperFilePath(helperFile, templatePath string) (string, bool) {
	if options.LoadHelperFileFunction != nil {
		return "", false
	}
	if !options.AllowLocalFileAccess {
		absPath, err := options.GetValidAbsPath(helperFile, templatePath)
		if err != nil {
			return "", false
		}
		return absPath, true
	}
	// With unrestricted local access the default loader opens the path as it
	// was given, which is relative to the process working directory.
	absPath, err := filepath.Abs(helperFile)
	if err != nil {
		return "", false
	}
	return absPath, true
}
