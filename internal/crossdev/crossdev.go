// Package crossdev recognises the error of a move or hard link between two
// file systems, which the callers answer with a verified copy. Is sees through
// wrapping (*os.LinkError, *fs.PathError, %w).
package crossdev
