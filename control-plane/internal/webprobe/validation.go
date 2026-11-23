package webprobe

// HasHTTPControlOrSpace reports whether s contains ASCII space, control bytes (<= 0x20), or DEL (0x7f).
func HasHTTPControlOrSpace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// HasCRLFOrCtrl reports whether s contains CR, LF, DEL, or non-tab ASCII control characters.
func HasCRLFOrCtrl(s string) bool {
	for _, r := range s {
		if r == '\r' || r == '\n' || r == 0x7f || (r < 0x20 && r != '\t') {
			return true
		}
	}
	return false
}
