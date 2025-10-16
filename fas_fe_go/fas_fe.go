package fas_fe_go

import (
	"fmt"
	"math"
	"math/big"
	"strconv"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

type advertisement struct {
	mpk []secp256k1.JacobianPoint
	cts []ElGamalCiphertext
}

type seller_state struct {
	msk []secp256k1.ModNScalar
	t   []secp256k1.ModNScalar
}

type aux_info struct {
	aux_f *secp256k1.JacobianPoint
	pi_f  *secp256k1.ModNScalar
}

func innerProductModN(v1, v2 []secp256k1.ModNScalar) *secp256k1.ModNScalar {
	total := new(secp256k1.ModNScalar).SetInt(0)
	size := len(v1)

	for i := 0; i < size; i++ {
		var temp secp256k1.ModNScalar
		temp.Mul2(&v1[i], &v2[i])
		total.Add(&temp)
	}

	return total
}

func index_of(arr []secp256k1.JacobianPoint, pt *secp256k1.JacobianPoint) int {
	len := len(arr)
	for i := 0; i < len; i++ {
		if EquivalentNonConst(&arr[i], pt) {
			return i
		}
	}
	return -1
}

func compute_discrete_log(point *secp256k1.JacobianPoint, bound int64) int64 {
	m := int64((math.Sqrt(float64(bound))))

	m_mod_n := createModNScalar(big.NewInt(m))

	n_min_m := new(secp256k1.ModNScalar).NegateVal(m_mod_n)

	var g_n_minus_m, tmp, g secp256k1.JacobianPoint

	secp256k1.ScalarBaseMultNonConst(n_min_m, &g_n_minus_m)
	secp256k1.ScalarBaseMultNonConst(new(secp256k1.ModNScalar).SetInt(0), &tmp)
	secp256k1.ScalarBaseMultNonConst(new(secp256k1.ModNScalar).SetInt(1), &g)

	arr := make([]secp256k1.JacobianPoint, m)
	arr = append(arr, tmp)

	for i := 1; int64(i) < m; i++ {
		secp256k1.AddNonConst(&tmp, &g, &tmp)
		arr = append(arr, tmp)
	}

	group_elem := point

	for i := 0; int64(i) < m; i++ {
		start := time.Now()
		k := index_of(arr, group_elem)
		end := time.Since(start)
		fmt.Println(end.Seconds())
		if k != -1 {
			return int64(i-1)*m + int64(k)
		} else {
			secp256k1.AddNonConst(group_elem, &g_n_minus_m, group_elem)
		}
	}

	return -1
}

func compute_discrete_log_dict(point *secp256k1.JacobianPoint, bound int64) int64 {
	m := int64((math.Sqrt(float64(bound))))

	m_mod_n := createModNScalar(big.NewInt(m))

	n_min_m := new(secp256k1.ModNScalar).NegateVal(m_mod_n)

	var g_n_minus_m, tmp, g secp256k1.JacobianPoint

	secp256k1.ScalarBaseMultNonConst(n_min_m, &g_n_minus_m)
	secp256k1.ScalarBaseMultNonConst(new(secp256k1.ModNScalar).SetInt(0), &tmp)
	secp256k1.ScalarBaseMultNonConst(new(secp256k1.ModNScalar).SetInt(1), &g)

	dict := make(map[string]int64, m)
	dict[tmp.X.String()] = 0

	for i := 1; int64(i) < m; i++ {
		secp256k1.AddNonConst(&tmp, &g, &tmp)
		tmp.ToAffine()
		dict[tmp.X.String()+tmp.Y.String()+tmp.Z.String()] = int64(i)
	}

	group_elem := point

	for i := 0; int64(i) < m; i++ {
		group_elem.ToAffine()
		k, ok := dict[group_elem.X.String()+group_elem.Y.String()+group_elem.Z.String()]
		if ok {
			return int64(i)*m + int64(k)
		} else {
			secp256k1.AddNonConst(group_elem, &g_n_minus_m, group_elem)
		}
	}

	return -1
}

func ipfe_kgen(msk []secp256k1.ModNScalar, f []secp256k1.ModNScalar) *secp256k1.ModNScalar {
	return innerProductModN(msk, f)
}

func ipfe_pubkgen(mpk []secp256k1.JacobianPoint, f []secp256k1.ModNScalar) *secp256k1.JacobianPoint {
	var pk_f secp256k1.JacobianPoint

	secp256k1.ScalarBaseMultNonConst(createModNScalar(big.NewInt(0)), &pk_f)

	for i, f_i := range f {
		var next secp256k1.JacobianPoint
		secp256k1.ScalarMultNonConst(&f_i, &mpk[i], &next)
		secp256k1.AddNonConst(&pk_f, &next, &pk_f)
	}

	return &pk_f
}

func ipfe_pubkgen_fast(mpk []secp256k1.JacobianPoint, f []secp256k1.ModNScalar) *secp256k1.JacobianPoint {
	weights_len := len(f) - 1
	binaries := make([]string, weights_len)
	for i := 0; i < weights_len; i++ {
		intval, _ := strconv.ParseInt(f[i].String(), 16, 64)
		binaries[i] = fmt.Sprintf("%16b", intval)
	}

	out := batch_multiply(mpk[:weights_len], binaries[:weights_len], get_max_bin_len(binaries))

	var last secp256k1.JacobianPoint
	secp256k1.ScalarMultNonConst(&f[weights_len], &mpk[weights_len], &last)
	secp256k1.AddNonConst(out, &last, out)

	return out
}

func dummy_wit(faslen int, max_wit int) []secp256k1.ModNScalar {
	dummy := make([]secp256k1.ModNScalar, faslen)
	val := *createModNScalar(newCryptoRandom(big.NewInt(int64(max_wit))))

	for i := 0; i < faslen; i++ {
		dummy[i] = val
	}

	return dummy
}

func dummy_adgen(faslen int, max_wit int) (advertisement, seller_state, []secp256k1.ModNScalar) {
	wit := dummy_wit(faslen, max_wit)

	mpk := make([]secp256k1.JacobianPoint, faslen+1)
	msk := make([]secp256k1.ModNScalar, faslen+1)

	sk, pk := ElGamalKeyGen()
	for i := 0; i < faslen+1; i++ {
		mpk[i] = *pk
		msk[i] = *sk
	}

	wit_tilde := make([]secp256k1.ModNScalar, faslen)
	copy(wit_tilde, wit)
	wit_tilde = append(wit_tilde, *createModNScalar(big.NewInt(0)))

	var cts []ElGamalCiphertext

	r := createModNScalar(newCryptoRandom(secp256k1.Params().P))
	ct := ElGamalEncryptionWithRandomness(&msk[0], &mpk[0], &wit_tilde[0], r)

	for i := 0; i < faslen; i++ {
		cts = append(cts, *ct)
	}

	ct_last := ElGamalEncryptionWithRandomness(&msk[faslen], &mpk[faslen], &wit_tilde[faslen], r)
	cts = append(cts, *ct_last)

	t := make([]secp256k1.ModNScalar, faslen)

	for i := 0; i < faslen; i++ {
		t[i] = *createModNScalar(newCryptoRandom(secp256k1.Params().P))
	}

	advt := advertisement{mpk, cts}
	st := seller_state{msk, t}

	return advt, st, wit
}

func adgen(wit []secp256k1.ModNScalar) (advertisement, seller_state) {
	faslen := len(wit)
	mpk := make([]secp256k1.JacobianPoint, faslen+1)
	msk := make([]secp256k1.ModNScalar, faslen+1)

	for i := 0; i < faslen+1; i++ {
		sk, pk := ElGamalKeyGen()
		mpk[i] = *pk
		msk[i] = *sk
	}

	wit_tilde := make([]secp256k1.ModNScalar, faslen)
	copy(wit_tilde, wit)
	wit_tilde = append(wit_tilde, *createModNScalar(big.NewInt(0)))

	var cts []ElGamalCiphertext

	r := createModNScalar(newCryptoRandom(secp256k1.Params().P))

	for i, w := range wit_tilde {
		ct := ElGamalEncryptionWithRandomness(&msk[i], &mpk[i], &w, r)

		cts = append(cts, *ct)
	}

	t := make([]secp256k1.ModNScalar, faslen)

	for i := 0; i < faslen; i++ {
		t[i] = *createModNScalar(newCryptoRandom(secp256k1.Params().P))
	}

	advt := advertisement{mpk, cts}
	st := seller_state{msk, t}

	return advt, st
}

func auxgen(advt advertisement, st *seller_state, f []secp256k1.ModNScalar) aux_info {
	faslen := len(f)

	pi_f := innerProductModN(st.t, f)

	f_tilde := make([]secp256k1.ModNScalar, faslen)
	copy(f_tilde, f)
	f_tilde = append(f_tilde, *pi_f)

	sk_f := ipfe_kgen(st.msk, f_tilde)

	var aux_f secp256k1.JacobianPoint
	secp256k1.ScalarBaseMultNonConst(sk_f, &aux_f)

	return aux_info{&aux_f, pi_f}
}

func auxverify(advt advertisement, f []secp256k1.ModNScalar, aux aux_info) bool {
	faslen := len(f)

	f_tilde := make([]secp256k1.ModNScalar, faslen)
	copy(f_tilde, f)
	f_tilde = append(f_tilde, *aux.pi_f)

	pk_f := ipfe_pubkgen_fast(advt.mpk, f_tilde)

	return EquivalentNonConst(pk_f, aux.aux_f)
}

func fpSign(sch_sk *secp256k1.ModNScalar, sch_vk *secp256k1.JacobianPoint, m []byte, pk_f *secp256k1.JacobianPoint) *SchnorrSignature {
	pre_sig, _ := normalSchnorrPreSign(sch_sk, sch_vk, pk_f, m)

	return pre_sig
}

func fpVerify(sch_vk *secp256k1.JacobianPoint, m []byte, pk_f *secp256k1.JacobianPoint, pre_sig *SchnorrSignature, advt advertisement, f []secp256k1.ModNScalar, aux aux_info) bool {
	return auxverify(advt, f, aux) && normalSchnorrPreVerify(sch_vk, pre_sig, pk_f, m)
}

func adapt(sch_vk *secp256k1.JacobianPoint, m []byte, st seller_state, f []secp256k1.ModNScalar, pre_sig *SchnorrSignature) *SchnorrSignature {
	faslen := len(f)

	pi_f := innerProductModN(st.t, f)

	f_tilde := make([]secp256k1.ModNScalar, faslen)
	copy(f_tilde, f)
	f_tilde = append(f_tilde, *pi_f)

	sk_f := ipfe_kgen(st.msk, f_tilde)

	sig, _ := normalSchnorrAdapt(pre_sig, sk_f)

	return sig
}

func fExt(pre_sig *SchnorrSignature, sig *SchnorrSignature, advt advertisement, aux aux_info, f []secp256k1.ModNScalar, bound int64) *secp256k1.ModNScalar {

	sk_f := normalSchnorrExtract(pre_sig, sig)

	faslen := len(f)

	f_tilde := make([]secp256k1.ModNScalar, faslen)
	copy(f_tilde, f)
	f_tilde = append(f_tilde, *aux.pi_f)

	var ct2 secp256k1.JacobianPoint

	secp256k1.ScalarBaseMultNonConst(new(secp256k1.ModNScalar).SetInt(0), &ct2)

	for i, f_tde_i := range f_tilde {
		var next secp256k1.JacobianPoint
		secp256k1.ScalarMultNonConst(&f_tde_i, advt.cts[i].ct2, &next)
		secp256k1.AddNonConst(&ct2, &next, &ct2)
	}

	dec_ct := ElGamalCiphertext{advt.cts[0].ct1, &ct2}
	return ElGamalDecryptFast(sk_f, makeZeroJacobian(), &dec_ct, bound)

}

func fExt_fast(pre_sig *SchnorrSignature, sig *SchnorrSignature, advt advertisement, aux aux_info, f []secp256k1.ModNScalar, bound int64) *secp256k1.ModNScalar {

	sk_f := normalSchnorrExtract(pre_sig, sig)

	faslen := len(f)

	f_tilde := make([]secp256k1.ModNScalar, faslen)
	copy(f_tilde, f)
	f_tilde = append(f_tilde, *aux.pi_f)

	ct2s := get_second_components(advt.cts)

	weights_len := len(f_tilde) - 1
	binaries := make([]string, weights_len)
	for i := 0; i < weights_len; i++ {
		intval, _ := strconv.ParseInt(f_tilde[i].String(), 16, 64)
		binaries[i] = fmt.Sprintf("%16b", intval)
	}

	ct2 := batch_multiply(ct2s[:weights_len], binaries[:weights_len], 16)

	var last secp256k1.JacobianPoint
	secp256k1.ScalarMultNonConst(&f_tilde[weights_len], &ct2s[weights_len], &last)
	secp256k1.AddNonConst(ct2, &last, ct2)

	dec_ct := ElGamalCiphertext{advt.cts[0].ct1, ct2}
	return ElGamalDecryptFast(sk_f, makeZeroJacobian(), &dec_ct, bound)

}
