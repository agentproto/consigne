package sign

// OVH computes the OVH "$1$" signature: "$1$" + hex(SHA-1(AS + "+" + CK + "+" + METHOD + "+" + URL + "+" + BODY + "+" + TIMESTAMP)).
// as and ck (application secret, consumer key) are read as is, without a copy in the heap.
func OVH(as, ck []byte, method, fullURL string, body []byte, timestamp string) string {
	plus := []byte("+")
	return "$1$" + sha1Hex(as, plus, ck, plus, []byte(method), plus, []byte(fullURL), plus, body, plus, []byte(timestamp))
}
