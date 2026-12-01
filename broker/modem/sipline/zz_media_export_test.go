package sipline

import "net"

// OfferSDP is a fresh offer's SDP body, with a new SRTP key.
func OfferSDP(ip net.IP, port int) (string, error) {
	o, err := newOffer(ip, port)
	if err != nil {
		return "", err
	}
	return o.String(), nil
}

// AnswerSDP is the line's answer body for codec pt under crypto tag.
func AnswerSDP(ip net.IP, port int, key []byte, pt int, tag string) string {
	return offer{ip: ip, port: port, key: key}.answerSDP(pt, tag)
}
