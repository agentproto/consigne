package sign

// OVH calcule la signature OVH « $1$ » : "$1$" + hex(SHA-1(AS + "+" + CK + "+" + MÉTHODE + "+" + URL + "+" + CORPS + "+" + HORODATAGE)).
// as et ck (secret d'application, clé de consommateur) sont lus tels quels, sans copie dans le tas.
func OVH(as, ck []byte, method, fullURL string, body []byte, timestamp string) string {
	plus := []byte("+")
	return "$1$" + sha1Hex(as, plus, ck, plus, []byte(method), plus, []byte(fullURL), plus, body, plus, []byte(timestamp))
}
