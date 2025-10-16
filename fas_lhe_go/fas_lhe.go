package fas_lhe_go

import (
	"fmt"
	"math/big"
	"sync"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

type advertisement struct {
	mpk *secp256k1.JacobianPoint
	cts []ElGamalCiphertext
}

type seller_state struct {
	msk *secp256k1.ModNScalar
	wit []big.Int
	rs  []secp256k1.ModNScalar
	sk  *secp256k1.ModNScalar
}

type aux_info struct {
	pk  *secp256k1.JacobianPoint
	cts []ElGamalCiphertext
}

// helper functions
func innerProduct(v1, v2 []big.Int) *big.Int {
	total := new(big.Int).SetInt64(0)
	size := len(v1)

	for i := 0; i < size; i++ {
		temp := new(big.Int).Mul(&v1[i], &v2[i])
		total.Add(total, temp)
	}

	return total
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

func powerTwo(pow int64) *big.Int {
	pow_big := new(big.Int).SetInt64(pow)
	return new(big.Int).Exp(new(big.Int).SetInt64(2), pow_big, nil)
}

// func eg_heval_fast(cts []ElGamalCiphertext, weights []big.Int) *ElGamalCiphertext {
// 	max := get_max_bin_len(weights)

// 	ct1s, ct2s := get_components(cts)

// 	ct1 := batch_multiply(ct1s, weights, max)
// 	ct2 := batch_multiply(ct2s, weights, max)

// 	return &ElGamalCiphertext{ct1, ct2}
// }

// eg_heval_fast computes ct1 and ct2 in parallel.
func eg_heval_fast(cts []ElGamalCiphertext, weights []big.Int) *ElGamalCiphertext {
	max := get_max_bin_len(weights)
	ct1s, ct2s := get_components(cts)

	// Prepare variables to hold the results.
	var (
		ct1, ct2 *secp256k1.JacobianPoint // replace with the actual return type of batch_multiply
		wg       sync.WaitGroup
	)

	wg.Add(2)

	// Compute ct1 in a goroutine.
	go func() {
		defer wg.Done()
		ct1 = batch_multiply(ct1s, weights, max)
	}()

	// Compute ct2 in a goroutine.
	go func() {
		defer wg.Done()
		ct2 = batch_multiply(ct2s, weights, max)
	}()

	// Wait for both to complete.
	wg.Wait()

	return &ElGamalCiphertext{ct1, ct2}
}

func eg_heval(cts []ElGamalCiphertext, weights []big.Int) *ElGamalCiphertext {

	var computed_eg_ct1 secp256k1.JacobianPoint
	var computed_eg_ct2 secp256k1.JacobianPoint

	cur_weight := createModNScalar(&weights[0])

	secp256k1.ScalarMultNonConst(cur_weight, cts[0].ct1, &computed_eg_ct1)
	secp256k1.ScalarMultNonConst(cur_weight, cts[0].ct2, &computed_eg_ct2)

	for i, eg_ct := range cts {
		if i != 0 {
			var next_eg_ct1 secp256k1.JacobianPoint
			var next_eg_ct2 secp256k1.JacobianPoint

			cur_weight = createModNScalar(&weights[i])

			secp256k1.ScalarMultNonConst(cur_weight, eg_ct.ct1, &next_eg_ct1)
			secp256k1.ScalarMultNonConst(cur_weight, eg_ct.ct2, &next_eg_ct2)

			secp256k1.AddNonConst(&computed_eg_ct1, &next_eg_ct1, &computed_eg_ct1)
			secp256k1.AddNonConst(&computed_eg_ct2, &next_eg_ct2, &computed_eg_ct2)
		}
	}

	combined_eg_ct := ElGamalCiphertext{&computed_eg_ct1, &computed_eg_ct2}

	return &combined_eg_ct
}

func eg_reval(rs []secp256k1.ModNScalar, weights []big.Int) *secp256k1.ModNScalar {
	ws := make([]secp256k1.ModNScalar, len(weights))
	for i := 0; i < len(weights); i++ {
		ws[i] = *createModNScalar(&weights[i])
	}
	res := innerProductModN(rs, ws)
	return res
}

func bin_heval(eg_cts []ElGamalCiphertext) *ElGamalCiphertext {
	curPow := powerTwo(int64(len(eg_cts) - 1))
	curPowMod := createModNScalar(curPow)

	var computed_eg_ct1 secp256k1.JacobianPoint
	var computed_eg_ct2 secp256k1.JacobianPoint

	secp256k1.ScalarMultNonConst(curPowMod, eg_cts[0].ct1, &computed_eg_ct1)
	secp256k1.ScalarMultNonConst(curPowMod, eg_cts[0].ct2, &computed_eg_ct2)

	for i, eg_ct := range eg_cts {
		if i != 0 {
			var next_eg_ct1 secp256k1.JacobianPoint
			var next_eg_ct2 secp256k1.JacobianPoint

			secp256k1.ScalarMultNonConst(curPowMod, eg_ct.ct1, &next_eg_ct1)
			secp256k1.ScalarMultNonConst(curPowMod, eg_ct.ct2, &next_eg_ct2)

			secp256k1.AddNonConst(&computed_eg_ct1, &next_eg_ct1, &computed_eg_ct1)
			secp256k1.AddNonConst(&computed_eg_ct2, &next_eg_ct2, &computed_eg_ct2)
		}
		curPow = curPow.Div(curPow, new(big.Int).SetInt64(2))
		curPowMod = createModNScalar(curPow)
	}

	combined_eg_ct := ElGamalCiphertext{&computed_eg_ct1, &computed_eg_ct2}

	return &combined_eg_ct
}

func bin_reval(binary string, bin_rs []secp256k1.ModNScalar) *secp256k1.ModNScalar {
	total_r := new(secp256k1.ModNScalar).SetInt(0)

	curPow := powerTwo(int64(len(binary) - 1))
	curPowMod := createModNScalar(curPow)

	for _, r := range bin_rs {
		var r_pow secp256k1.ModNScalar
		r_pow.Mul2(curPowMod, &r)
		total_r.Add(&r_pow)

		curPow = curPow.Div(curPow, new(big.Int).SetInt64(2))
		curPowMod = createModNScalar(curPow)
	}

	return total_r
}

// AdGen
func adgen(wit []big.Int) (advertisement, seller_state) {
	msk, mpk := ElGamalKeyGen()

	var cts []ElGamalCiphertext
	var rs []secp256k1.ModNScalar
	var r *secp256k1.ModNScalar

	for _, w := range wit {
		r = createModNScalar(newCryptoRandom(secp256k1.Params().P))

		ct := ElGamalEncryptionWithRandomness(msk, mpk, createModNScalar(&w), r)

		rs = append(rs, *r)
		cts = append(cts, *ct)
	}

	advt := advertisement{mpk, cts}
	st := seller_state{msk, wit, rs, createModNScalar(new(big.Int).SetInt64(0))}

	return advt, st
}

func dummy_wit(faslen int, max_wit int) []big.Int {
	dummy := make([]big.Int, faslen)
	val := *newCryptoRandom(big.NewInt(int64(max_wit)))

	for i := 0; i < faslen; i++ {
		dummy[i] = val
	}

	return dummy
}

func dummy_adgen(faslen int, max_wit int) (advertisement, seller_state, []big.Int) {
	wit := dummy_wit(faslen, max_wit)

	msk, mpk := ElGamalKeyGen()

	cts := make([]ElGamalCiphertext, faslen)
	rs := make([]secp256k1.ModNScalar, faslen)

	r := createModNScalar(newCryptoRandom(secp256k1.Params().P))
	ct := ElGamalEncryptionWithRandomness(msk, mpk, createModNScalar(&wit[0]), r)

	for i := 0; i < faslen; i++ {
		cts[i] = *ct.Copy()
		rs[i] = *r
	}

	advt := advertisement{mpk, cts}
	st := seller_state{msk, wit, rs, createModNScalar(new(big.Int).SetInt64(0))}

	return advt, st, wit
}

// AuxGen
func auxgen(advt advertisement, st *seller_state, weights []big.Int) (aux_info, []ElGamalBitProof, *pope_proof) {
	f_wit := innerProduct(st.wit, weights)

	f_wit_modn := createModNScalar(f_wit)

	binary := f_wit.Text(2)

	eg_sk, eg_pk := ElGamalKeyGen()

	var eg_cts []ElGamalCiphertext
	var eg_rs []secp256k1.ModNScalar

	var eg_pfs []ElGamalBitProof

	for _, bit := range binary {
		var beta, bitVal *secp256k1.ModNScalar
		b := uint32(bit - '0')
		bitVal = new(secp256k1.ModNScalar).SetInt(b)

		beta = createModNScalar(newCryptoRandom(secp256k1.Params().P))

		ct := ElGamalEncryptionWithRandomness(eg_sk, eg_pk, bitVal, beta)

		eg_cts = append(eg_cts, *ElGamalEncryptionWithRandomness(eg_sk, eg_pk, bitVal, beta))
		eg_rs = append(eg_rs, *beta)
		eg_pfs = append(eg_pfs, *proveElGamalBitCorrectness(eg_pk, ct.ct1, ct.ct2, b, beta))
	}

	//ct_hat := eg_heval_fast(advt.cts, weights)
	r_hat := eg_reval(st.rs, weights)
	ct_hat := ElGamalEncryptionWithRandomness(st.msk, advt.mpk, f_wit_modn, r_hat)

	r_tde := bin_reval(binary, eg_rs)
	ct_tde := ElGamalEncryptionWithRandomness(eg_sk, eg_pk, f_wit_modn, r_tde)

	stmt := pope_stmt{advt.mpk, eg_pk, ct_hat, ct_tde}

	wit := pope_wit{st.msk, eg_sk, r_hat, r_tde, f_wit_modn}

	nizk_pf_eq := pope_prove(stmt, wit)

	aux := aux_info{eg_pk, eg_cts}

	st.sk = eg_sk

	return aux, eg_pfs, nizk_pf_eq
}

// AuxVerify
func auxverify(advt advertisement, weights []big.Int, aux aux_info, nizk_pf_eq pope_proof, eg_pfs []ElGamalBitProof) bool {
	for _, eg_pf := range eg_pfs {
		if !verifyProofBitElGamal(&eg_pf) {
			fmt.Printf("ElGamal Bit Proofs error. ---> \033[31mFAILED\033[0m\n")
			return false
		}
	}

	// fmt.Printf("ElGamal Bit Proofs Done! ---> \033[32mPASSED\033[0m\n")

	ct_hat := eg_heval_fast(advt.cts, weights)
	ct_tde := bin_heval(aux.cts)

	stmt := pope_stmt{advt.mpk, aux.pk, ct_hat, ct_tde}

	return pope_verify(stmt, nizk_pf_eq)
}

func fpSign(sch_sk *secp256k1.ModNScalar, sch_vk *secp256k1.JacobianPoint, m []byte, pk_eg *secp256k1.JacobianPoint) *SchnorrSignature {
	pre_sig, _ := normalSchnorrPreSign(sch_sk, sch_vk, pk_eg, m)

	return pre_sig
}

func fpVerify(sch_vk *secp256k1.JacobianPoint, m []byte, pk_eg *secp256k1.JacobianPoint, pre_sig *SchnorrSignature) bool {
	return normalSchnorrPreVerify(sch_vk, pre_sig, pk_eg, m)
}

func adapt(sch_vk *secp256k1.JacobianPoint, m []byte, eg_sk *secp256k1.ModNScalar, pre_sig *SchnorrSignature) *SchnorrSignature {
	sig, _ := normalSchnorrAdapt(pre_sig, eg_sk)

	return sig
}

func fExt(eg_pk *secp256k1.JacobianPoint, pre_sig *SchnorrSignature, sig *SchnorrSignature, eg_cts []ElGamalCiphertext) big.Int {
	eg_sk := normalSchnorrExtract(pre_sig, sig)

	var wit big.Int

	curPow := powerTwo(int64(len(eg_cts) - 1))

	for _, ct := range eg_cts {
		b := ElGamalBitDecrypt(eg_sk, eg_pk, &ct)
		temp := new(big.Int).Mul(curPow, new(big.Int).SetInt64(int64(b)))
		wit.Add(&wit, temp)
		//fmt.Println(sum)
		curPow = curPow.Div(curPow, new(big.Int).SetInt64(2))
	}

	return wit
}
