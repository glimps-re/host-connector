package extractrule

const (
	// ZipBombThreshold is the output size, in bytes, over which a member may be a bomb.
	ZipBombThreshold int64 = 3 * 1000 * 1000 * 1000
	// ZipBombRatio is the output to input ratio over which a large member is a bomb.
	ZipBombRatio int64 = 100
)

// IsBomb tells whether written bytes out of packed bytes are a bomb: more than
// ZipBombThreshold and a ratio over ZipBombRatio. A packed size of 0 or less
// makes any output over the threshold a bomb.
func IsBomb(written, packed int64) bool {
	if written <= ZipBombThreshold {
		return false
	}
	return packed <= 0 || written/packed > ZipBombRatio
}
