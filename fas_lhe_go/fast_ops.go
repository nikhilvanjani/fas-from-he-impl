package fas_lhe_go

import (
	"math/big"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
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

func batch_multiply(pts []secp256k1.JacobianPoint, pows []big.Int, max_bin_len int) *secp256k1.JacobianPoint {
	buckets := make([]secp256k1.JacobianPoint, max_bin_len)
	present := make([]bool, max_bin_len)

	for i, p := range pows {
		binary := p.Text(2)
		offset := max_bin_len - len(binary)
		for j, c := range binary {
			if c == '1' {
				secp256k1.AddNonConst(&buckets[offset+j], &pts[i], &buckets[offset+j])
				present[offset+j] = true
			}
		}
	}

	curPow := powerTwo(int64(max_bin_len - 1))
	curPowMod := createModNScalar(curPow)

	var computed secp256k1.JacobianPoint

	for i, pt := range buckets {
		if present[i] {
			var next secp256k1.JacobianPoint
			secp256k1.ScalarMultNonConst(curPowMod, &pt, &next)
			secp256k1.AddNonConst(&computed, &next, &computed)
		}

		curPow = curPow.Div(curPow, new(big.Int).SetInt64(2))
		curPowMod = createModNScalar(curPow)
	}

	return &computed
}
