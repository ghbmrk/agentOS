package proc

import "crypto/cipher"

// openSeen is an AEAD that keeps every plaintext its Open returns, so a
// test can read what the caller left in it (KRN-proc-fu4, #6866).
type openSeen struct {
	cipher.AEAD
	pts [][]byte
}

func (o *openSeen) Open(dst, nonce, ct, aad []byte) ([]byte, error) {
	pt, err := o.AEAD.Open(dst, nonce, ct, aad)
	if pt != nil {
		o.pts = append(o.pts, pt)
	}
	return pt, err
}
