package bgn_fas

import (
	"math/big"

	"github.com/sachaservan/bgn"
)

func get_max_bin_len(pows []big.Int) int {
	max := 0
	for _, p := range pows {
		bin_len := len(p.Text(2))
		if bin_len > max {
			max = bin_len
		}
	}
	return max
}

func batch_multiply(bgn_pk *bgn.PublicKey, pts []bgn.Ciphertext, pows []big.Int, max_bin_len int) *bgn.Ciphertext {
	buckets := make([]bgn.Ciphertext, max_bin_len)
	present := make([]bool, max_bin_len)

	for i := range buckets {
		buckets[i] = *bgn_pk.EncryptDeterministic(big.NewInt(0))
	}

	for i, p := range pows {
		binary := p.Text(2)
		offset := max_bin_len - len(binary)
		for j, c := range binary {
			if c == '1' {
				buckets[offset+j] = *bgn_pk.Add(&buckets[offset+j], &pts[i])
				present[offset+j] = true
			}
		}
	}

	curPow := powerTwo(int64(max_bin_len - 1))

	computed := bgn_pk.EncryptDeterministic(big.NewInt(0))

	for i, pt := range buckets {
		if present[i] {
			next := bgn_pk.MultConst(&pt, curPow)
			computed = bgn_pk.Add(computed, next)
		}

		curPow = curPow.Div(curPow, new(big.Int).SetInt64(2))
	}

	return computed
}
