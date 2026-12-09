//go:build !windows

package main

import "os"

func restrictCredentialFile(file *os.File) error {
	return file.Chmod(0600)
}
