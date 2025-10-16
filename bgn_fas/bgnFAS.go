package bgn_fas

import (
	"crypto/rand"
	"fmt"
	"log"
	"math"
	"math/big"
	"sync"
	"time"

	"github.com/Nik-U/pbc"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/sachaservan/bgn"
)

func getColor2(event time.Duration) string {
	event_seconds := event.Seconds()
	switch {
	case event_seconds < float64(1):
		return "\033[96m"
	case event_seconds < float64(5):
		return "\033[32m"
	case event_seconds < float64(10):
		return "\033[93m"
	case event_seconds < float64(100):
		return "\033[95m"
	default:
		return "\033[31m"
	}
}

type Proof struct {
	K_bgn   *bgn.Ciphertext
	K_eg    *ElGamalCiphertext
	z       *big.Int
	r_bgn_1 *big.Int
	r_bgn_2 *big.Int
	r_eg    *secp256k1.ModNScalar
	c       *big.Int
}

type ElGamalBitProof struct {
	u       *secp256k1.JacobianPoint
	v       *secp256k1.JacobianPoint
	w_0     *secp256k1.JacobianPoint
	w_1     *secp256k1.JacobianPoint
	v_t0    *secp256k1.JacobianPoint
	w_t0    *secp256k1.JacobianPoint
	v_t1    *secp256k1.JacobianPoint
	w_t1    *secp256k1.JacobianPoint
	c       *secp256k1.ModNScalar
	c0      *secp256k1.ModNScalar
	beta_z0 *secp256k1.ModNScalar
	beta_z1 *secp256k1.ModNScalar
}

//func setup() *bgn.PublicKey {
//	pk, _, _ := bgn.NewKeyGen(KEYBITS, big.NewInt(MSGSPACE), POLYBASE, FPSCALEBASE, FPPREC, DET)
//
//	return pk
//}

func dummy_gen(size, maxWit int64) []big.Int {
	val := *newCryptoRandom(new(big.Int).SetInt64(maxWit))
	vals := make([]big.Int, size)
	for i := 0; int64(i) < size; i++ {
		vals[i] = val
	}
	return vals
}

func dummy_adgen(bgn_pk *bgn.PublicKey, wits []big.Int, squares bool) ([]bgn.Ciphertext, []bgn.Ciphertext, []big.Int) {
	size := int64(len(wits))

	bgn_cts := make([]bgn.Ciphertext, size)
	bgn_squared := make([]bgn.Ciphertext, size)
	rvals := make([]big.Int, size)

	r := *newCryptoRandom(bgn_pk.N)
	bgn_ct := bgn_pk.EncryptWithRandomness(&wits[0], &r)
	bgn_square := bgn_pk.Mult(bgn_ct, bgn_ct)

	for i := 0; int64(i) < size; i++ {
		rvals[i] = r
		bgn_cts[i] = *bgn_ct
		bgn_squared[i] = *bgn_square
	}

	if !squares {
		bgn_squared = nil
	}

	return bgn_cts, bgn_squared, rvals
}

func generate_1_weights(size int64) []big.Int {
	weights := make([]big.Int, size)
	one := new(big.Int).SetInt64(1)

	for i := 0; int64(i) < size; i++ {
		weights[i] = *one
	}

	return weights
}

func generate_weights(size, maxWeight int64) []big.Int {
	weights := make([]big.Int, size)
	max := new(big.Int).SetInt64(maxWeight + 1)

	for i := 0; int64(i) < size; i++ {
		weights[i] = *newCryptoRandom(max)
	}

	return weights
}

func dummy_gen_sofm(size, latent_size, maxWit int64) (*big.Int, [][]big.Int) {
	val := *newCryptoRandom(new(big.Int).SetInt64(maxWit))
	vals := make([][]big.Int, size)
	for i := 0; int64(i) < size; i++ {
		vals[i] = make([]big.Int, latent_size)
	}

	for i := 0; int64(i) < size; i++ {
		for j := 0; int64(j) < latent_size; j++ {
			vals[i][j] = val
		}
	}

	w0 := newCryptoRandom(new(big.Int).SetInt64(maxWit))

	return w0, vals
}

func dummy_adgen_sofm(bgn_pk *bgn.PublicKey, w0 *big.Int, weights []big.Int, latents [][]big.Int) (*bgn.Ciphertext, *big.Int, []bgn.Ciphertext, []big.Int, [][]bgn.Ciphertext, [][]big.Int) {

	w0_r := newCryptoRandom(bgn_pk.N)
	w0_ct := bgn_pk.EncryptWithRandomness(w0, w0_r)

	size := len(weights)

	weight_cts := make([]bgn.Ciphertext, size)
	weight_rvals := make([]big.Int, size)

	weight_r_0 := newCryptoRandom(bgn_pk.N)
	weight_ct_0 := bgn_pk.EncryptWithRandomness(new(big.Int).SetInt64(0), weight_r_0)

	weight_r_1 := newCryptoRandom(bgn_pk.N)
	weight_ct_1 := bgn_pk.EncryptWithRandomness(new(big.Int).SetInt64(1), weight_r_1)

	for i := range weight_cts {
		if weights[i].Cmp(new(big.Int).SetInt64(0)) == 0 {
			weight_cts[i] = *weight_ct_0
			weight_rvals[i] = *weight_r_0
			//fmt.Printf("Here at index %v.\n", i)
		} else if weights[i].Cmp(new(big.Int).SetInt64(1)) == 0 {
			weight_cts[i] = *weight_ct_1
			weight_rvals[i] = *weight_r_1
		} else {
			r_val := newCryptoRandom(bgn_pk.N)
			new_ct := bgn_pk.EncryptWithRandomness(&weights[i], r_val)
			weight_cts[i] = *new_ct
			weight_rvals[i] = *r_val
		}
	}

	latent_cts := make([][]bgn.Ciphertext, size)
	latent_rvals := make([][]big.Int, size)

	for i := range latent_cts {
		latent_cts[i] = make([]bgn.Ciphertext, len(latents[i]))
		latent_rvals[i] = make([]big.Int, len(latents[i]))
	}

	latent_r := newCryptoRandom(bgn_pk.N)
	latent_ct := bgn_pk.EncryptWithRandomness(&latents[0][0], latent_r)

	for i := range latent_cts {
		//latent_r := newCryptoRandom(bgn_pk.N)
		//latent_ct := bgn_pk.EncryptWithRandomness(&latents[i][0], latent_r)
		for j := range latent_cts[i] {
			latent_cts[i][j] = *latent_ct
			latent_rvals[i][j] = *latent_r
		}
	}

	return w0_ct, w0_r, weight_cts, weight_rvals, latent_cts, latent_rvals
}

func adgenWorker(id int, bgn_pk *bgn.PublicKey, wit *big.Int, out_cts []bgn.Ciphertext, out_rvals []big.Int, wg *sync.WaitGroup) {
	defer wg.Done() // Signal when the goroutine finishes
	//fmt.Printf("Worker %d starting\n", id)
	r := newCryptoRandom(bgn_pk.N)
	out_rvals[id] = *r
	s_t := time.Now()
	out_cts[id] = *bgn_pk.EncryptWithRandomness(wit, r)
	e_t := time.Since(s_t)
	fmt.Printf("Worker %d done. Time: %.9f\n", id, e_t.Seconds())
}

func adgen(bgn_pk *bgn.PublicKey, wits []big.Int) ([]bgn.Ciphertext, []big.Int) {

	//var rvals []big.Int
	//var r big.Int
	//var bgn_cts []bgn.Ciphertext
	//var bgn_ct *bgn.Ciphertext

	size := len(wits)

	bgn_cts := make([]bgn.Ciphertext, size)
	rvals := make([]big.Int, size)

	// do a BGN encryption for each witness
	for i, w := range wits {
		r := *newCryptoRandom(bgn_pk.N)

		rvals[i] = r

		bgn_ct := bgn_pk.EncryptWithRandomness(&w, &r)

		bgn_cts[i] = *bgn_ct
		if i%10000 == 0 {
			fmt.Printf("%v cts generated.\n", i)
		}
	}

	return bgn_cts, rvals

	// size := len(wits)

	// var wg sync.WaitGroup
	// wg.Add(size)
	// bgn_cts := make([]bgn.Ciphertext, size)
	// rvals := make([]big.Int, size)

	// s := time.Now()
	// // do a BGN encryption for each witness
	// for i := 0; i < size; i++ {
	// 	go adgenWorker(i, bgn_pk, &wits[i], bgn_cts, rvals, &wg)
	// }

	// wg.Wait()
	// e := time.Since(s)

	// fmt.Printf("All workers done. Time: %.9f\n\n", e.Seconds())

	// return bgn_cts, rvals
}

// func adverify() {
//  fmt.Println("testing")
// }

func fpSign1(bgn_pk *bgn.PublicKey, rvals []big.Int, wit, weights []big.Int, bx, bc, bf int64) (*secp256k1.ModNScalar, *secp256k1.JacobianPoint, []ElGamalCiphertext, []ElGamalBitProof, []Proof) {

	//g_pow, h_pow, i_pow := rEvalSTD(wit, rvals)

	//g_pow_64 := g_pow.Int64()

	std := GetWeightedSTD(wit, weights)

	binary := std.Text(2)

	eg_sk, eg_pk := ElGamalKeyGen(20)
	var beta, bitVal *secp256k1.ModNScalar

	var eg_cts []ElGamalCiphertext
	var eg_rs []secp256k1.ModNScalar

	var eg_pfs []ElGamalBitProof

	// get element less than curve size
	max := secp256k1.Params().P

	for _, bit := range binary {
		b := uint32(bit - '0')
		bitVal = new(secp256k1.ModNScalar).SetInt(b)

		beta = createModNScalar(newCryptoRandom(max))

		ct := ElGamalEncryptionWithRandomness(eg_sk, eg_pk, bitVal, beta)

		eg_cts = append(eg_cts, *ElGamalEncryptionWithRandomness(eg_sk, eg_pk, bitVal, beta))
		eg_rs = append(eg_rs, *beta)
		eg_pfs = append(eg_pfs, *proveElGamalBitCorrectness(eg_pk, ct.ct1, ct.ct2, b, beta, bc))
	}

	total_eg_r := new(secp256k1.ModNScalar).SetInt(0)

	curPow := powerTwo(int64(len(binary) - 1))

	for _, eg_r := range eg_rs {
		r_pow := new(secp256k1.ModNScalar).SetInt(0)
		r_pow.Mul2(createModNScalar(curPow), &eg_r)
		total_eg_r.Add2(total_eg_r, r_pow)

		curPow = curPow.Div(curPow, new(big.Int).SetInt64(2))
	}

	_, h_pow, i_pow := rEvalWeightedSTD(bgn_pk, wit, weights, rvals)

	var pfs []Proof

	for i := 0; i < 2; i++ {
		pfs = append(pfs, *proveEquality(bgn_pk, eg_sk, eg_pk, bx, bc, bf, &std, h_pow, i_pow, total_eg_r))
	}

	//fmt.Printf("\nh_pow: %v\ni_pow: %v\n", h_pow, i_pow)

	return eg_sk, eg_pk, eg_cts, eg_pfs, pfs
}

func fpVerify1(bgn_pk *bgn.PublicKey, bgn_cts, bgn_cts_squared []bgn.Ciphertext, weights []big.Int, eg_sk *secp256k1.ModNScalar, eg_pk *secp256k1.JacobianPoint, eg_cts []ElGamalCiphertext, eg_pfs []ElGamalBitProof, pfs []Proof) bool {

	for _, eg_pf := range eg_pfs {
		if !verifyProofBitElGamal(&eg_pf) {
			fmt.Printf("ElGamal Bit Proofs error. ---> \033[31mFAILED\033[0m\n")
			return false
		}
	}

	fmt.Printf("ElGamal Bit Proofs Done! ---> \033[32mPASSED\033[0m\n")

	s := time.Now()

	eval := hEvalWeightedSTD(bgn_pk, bgn_cts, bgn_cts_squared, weights)

	e := time.Since(s)

	fmt.Printf("%vheval\n", getColor2(e))
	fmt.Printf("%v%.9f\033[0m\n", getColor2(e), e.Seconds())
	//fmt.Println("Homormophically evaluated BGN Ciphertext:")
	//fmt.Println(eval)

	curPow := powerTwo(int64(len(eg_cts) - 1))
	curPowMod := createModNScalar(curPow)

	computed_eg_ct1 := makeZeroJacobian()
	computed_eg_ct2 := makeZeroJacobian()

	secp256k1.ScalarMultNonConst(curPowMod, eg_cts[0].ct1, computed_eg_ct1)
	secp256k1.ScalarMultNonConst(curPowMod, eg_cts[0].ct2, computed_eg_ct2)

	for i, eg_ct := range eg_cts {
		if i != 0 {
			next_eg_ct1 := makeZeroJacobian()
			next_eg_ct2 := makeZeroJacobian()
			secp256k1.ScalarMultNonConst(curPowMod, eg_ct.ct1, next_eg_ct1)
			secp256k1.ScalarMultNonConst(curPowMod, eg_ct.ct2, next_eg_ct2)

			secp256k1.AddNonConst(computed_eg_ct1, next_eg_ct1, computed_eg_ct1)
			secp256k1.AddNonConst(computed_eg_ct2, next_eg_ct2, computed_eg_ct2)
		}
		curPow = curPow.Div(curPow, new(big.Int).SetInt64(2))
		curPowMod = createModNScalar(curPow)
	}

	combined_eg_ct := ElGamalCiphertext{computed_eg_ct1, computed_eg_ct2}

	for j, pf := range pfs {
		if !verifyProofEquality(bgn_pk, eg_sk, eg_pk, &combined_eg_ct, eval, &pf) {
			fmt.Printf("PoE error. ---> \033[31mFAILED\033[0m\n")
			return false
		} else {
			fmt.Printf("PoE #%v passed. ---> \033[32mPASSED\033[0m\n", j)
		}
	}

	fmt.Printf("PoE passed. ---> \033[32mPASSED\033[0m\n")

	return true
}

func fpSign1_sofm(bgn_pk *bgn.PublicKey, w0 *big.Int, w0_r *big.Int, x_vals, weights, weight_rvals []big.Int, latents, latent_rvals [][]big.Int, bx, bc, bf int64) (*secp256k1.ModNScalar, *secp256k1.JacobianPoint, []ElGamalCiphertext, []ElGamalBitProof, []Proof) {

	sofm := GetSOFM(w0, x_vals, weights, latents)

	binary := sofm.Text(2)

	//fmt.Printf("binary rep of sofm: %v\n", binary)

	eg_sk, eg_pk := ElGamalKeyGen(20)
	var beta, bitVal *secp256k1.ModNScalar

	var eg_cts []ElGamalCiphertext
	var eg_rs []secp256k1.ModNScalar

	var eg_pfs []ElGamalBitProof

	// get element less than curve size
	max := secp256k1.Params().P

	for _, bit := range binary {
		b := uint32(bit - '0')
		bitVal = new(secp256k1.ModNScalar).SetInt(b)

		beta = createModNScalar(newCryptoRandom(max))

		ct := ElGamalEncryptionWithRandomness(eg_sk, eg_pk, bitVal, beta)

		eg_cts = append(eg_cts, *ElGamalEncryptionWithRandomness(eg_sk, eg_pk, bitVal, beta))
		eg_rs = append(eg_rs, *beta)
		eg_pfs = append(eg_pfs, *proveElGamalBitCorrectness(eg_pk, ct.ct1, ct.ct2, b, beta, bc))
	}

	total_eg_r := new(secp256k1.ModNScalar).SetInt(0)

	curPow := powerTwo(int64(len(binary) - 1))

	for _, eg_r := range eg_rs {
		r_pow := new(secp256k1.ModNScalar).SetInt(0)
		r_pow.Mul2(createModNScalar(curPow), &eg_r)
		total_eg_r.Add2(total_eg_r, r_pow)

		curPow = curPow.Div(curPow, new(big.Int).SetInt64(2))
	}

	_, h_pow, i_pow := rEvalSOFM(bgn_pk, w0, w0_r, x_vals, weights, weight_rvals, latents, latent_rvals)

	//fmt.Printf("sofm  from   GetSOFM: %v\n", &sofm)
	//fmt.Printf("g_pow from rEvalSOFM: %v\n", g_pow)

	var pfs []Proof

	for i := 0; i < 2; i++ {
		pfs = append(pfs, *proveEquality(bgn_pk, eg_sk, eg_pk, bx, bc, bf, &sofm, h_pow, i_pow, total_eg_r))
	}

	//fmt.Printf("\nh_pow: %v\ni_pow: %v\n", h_pow, i_pow)

	return eg_sk, eg_pk, eg_cts, eg_pfs, pfs
}

func fpVerify1_sofm(bgn_pk *bgn.PublicKey, x_vals []big.Int, w0 *bgn.Ciphertext, weights []bgn.Ciphertext, latents [][]bgn.Ciphertext, eg_sk *secp256k1.ModNScalar, eg_pk *secp256k1.JacobianPoint, eg_cts []ElGamalCiphertext, eg_pfs []ElGamalBitProof, pfs []Proof) bool {

	for _, eg_pf := range eg_pfs {
		if !verifyProofBitElGamal(&eg_pf) {
			fmt.Printf("ElGamal Bit Proofs error. ---> \033[31mFAILED\033[0m\n")
			return false
		}
	}

	fmt.Printf("ElGamal Bit Proofs Done! ---> \033[32mPASSED\033[0m\n")

	s := time.Now()
	eval := hEvalSOFM(bgn_pk, x_vals, w0, weights, latents)
	e := time.Since(s)

	fmt.Printf("%v heval: %.9f\033[0m\n", getColor2(e), e.Seconds())
	//fmt.Println("Homormophically evaluated BGN Ciphertext:")
	//fmt.Println(eval)

	curPow := powerTwo(int64(len(eg_cts) - 1))
	curPowMod := createModNScalar(curPow)

	computed_eg_ct1 := makeZeroJacobian()
	computed_eg_ct2 := makeZeroJacobian()

	secp256k1.ScalarMultNonConst(curPowMod, eg_cts[0].ct1, computed_eg_ct1)
	secp256k1.ScalarMultNonConst(curPowMod, eg_cts[0].ct2, computed_eg_ct2)

	for i, eg_ct := range eg_cts {
		if i != 0 {
			next_eg_ct1 := makeZeroJacobian()
			next_eg_ct2 := makeZeroJacobian()
			secp256k1.ScalarMultNonConst(curPowMod, eg_ct.ct1, next_eg_ct1)
			secp256k1.ScalarMultNonConst(curPowMod, eg_ct.ct2, next_eg_ct2)

			secp256k1.AddNonConst(computed_eg_ct1, next_eg_ct1, computed_eg_ct1)
			secp256k1.AddNonConst(computed_eg_ct2, next_eg_ct2, computed_eg_ct2)
		}
		curPow = curPow.Div(curPow, new(big.Int).SetInt64(2))
		curPowMod = createModNScalar(curPow)
	}

	combined_eg_ct := ElGamalCiphertext{computed_eg_ct1, computed_eg_ct2}

	for j, pf := range pfs {
		if !verifyProofEquality(bgn_pk, eg_sk, eg_pk, &combined_eg_ct, eval, &pf) {
			fmt.Printf("PoE error. ---> \033[31mFAILED\033[0m\n")
			return false
		} else {
			fmt.Printf("PoE #%v passed. ---> \033[32mPASSED\033[0m\n", j)
		}
	}

	fmt.Printf("PoE passed. ---> \033[32mPASSED\033[0m\n")

	return true
}

func fpSign2(sch_sk *secp256k1.ModNScalar, sch_vk *secp256k1.JacobianPoint, m []byte, eg_pk *secp256k1.JacobianPoint) *SchnorrSignature {
	pre_sig, _ := normalSchnorrPreSign(sch_sk, sch_vk, eg_pk, m)

	return pre_sig
}

func fpVerify2(sch_vk *secp256k1.JacobianPoint, m []byte, eg_pk *secp256k1.JacobianPoint, pre_sig *SchnorrSignature) bool {
	return normalSchnorrPreVerify(sch_vk, pre_sig, eg_pk, m)
}

func adapt(sch_vk *secp256k1.JacobianPoint, m []byte, eg_sk *secp256k1.ModNScalar, pre_sig *SchnorrSignature) *SchnorrSignature {
	sig, _ := normalSchnorrAdapt(pre_sig, eg_sk)

	return sig
}

func fExt(eg_pk *secp256k1.JacobianPoint, pre_sig *SchnorrSignature, sig *SchnorrSignature, eg_cts []ElGamalCiphertext) big.Int {
	var bits []uint32

	eg_sk := normalSchnorrExtract(pre_sig, sig)

	for _, ct := range eg_cts {
		bits = append(bits, ElGamalBitDecrypt(eg_sk, eg_pk, &ct))
	}

	var wit big.Int

	curPow := powerTwo(int64(len(bits) - 1))

	for _, b := range bits {
		temp := new(big.Int).Mul(curPow, new(big.Int).SetInt64(int64(b)))
		wit.Add(&wit, temp)
		//fmt.Println(sum)
		curPow = curPow.Div(curPow, new(big.Int).SetInt64(2))
	}

	return wit
}

func GetSTD(nums []big.Int) big.Int {
	var sum, l big.Int

	for _, num := range nums {
		sum.Add(&sum, &num)
		l.Add(&l, new(big.Int).SetInt64(1))
	}

	var total big.Int

	for _, num := range nums {
		temp := new(big.Int).Mul(&num, &l)
		temp2 := new(big.Int).Sub(temp, &sum)
		temp3 := new(big.Int).Mul(temp2, temp2)
		total.Add(&total, temp3)
	}

	return total
}

func GetWeightedSTD(nums, weights []big.Int) big.Int {
	var sum, l big.Int

	for i, num := range nums {
		weighted := new(big.Int).Mul(&num, &weights[i])
		sum.Add(&sum, weighted)
		l.Add(&l, new(big.Int).SetInt64(1))
	}

	var total big.Int

	for i, num := range nums {
		temp := new(big.Int).Mul(&num, &l)
		temp.Mul(temp, &weights[i])
		temp2 := new(big.Int).Sub(temp, &sum)
		temp3 := new(big.Int).Mul(temp2, temp2)
		total.Add(&total, temp3)
	}

	return total
}

func GetSOFM(w0 *big.Int, x_vals, weights []big.Int, latents [][]big.Int) big.Int {
	var sum big.Int

	for i, x := range x_vals {
		weighted := new(big.Int).Mul(&x, &weights[i])
		sum.Add(&sum, weighted)
	}

	term3 := new(big.Int).SetInt64(0)
	size := len(latents)
	for i := 0; i < size; i++ {
		if x_vals[i].Cmp(new(big.Int).SetInt64(0)) != 0 {
			for j := i + 1; j < size; j++ {
				if x_vals[j].Cmp(new(big.Int).SetInt64(0)) != 0 {
					x_prod := new(big.Int).Mul(&x_vals[i], &x_vals[j])
					inner_prod := innerProduct(latents[i], latents[j])
					temp := new(big.Int).Mul(x_prod, &inner_prod)
					term3.Add(term3, temp)
				}
			}
		}
	}

	total := new(big.Int).Add(w0, &sum)
	total.Add(total, term3)

	return *total
}

func innerProduct(v1, v2 []big.Int) big.Int {
	total := new(big.Int).SetInt64(0)
	size := len(v1)

	for i := 0; i < size; i++ {
		temp := new(big.Int).Mul(&v1[i], &v2[i])
		total.Add(total, temp)
	}

	return *total
}

func innerProductCT(bgn_pk *bgn.PublicKey, v1, v2 []bgn.Ciphertext) *bgn.Ciphertext {
	total := makeL2(bgn_pk, bgn_pk.EncryptDeterministic(big.NewInt(0)))
	size := len(v1)

	for i := 0; i < size; i++ {
		temp := bgn_pk.Mult(&v1[i], &v2[i])
		total = bgn_pk.Add(total, temp)
	}

	return total
}

func multiPair(bgn_pk *bgn.PublicKey, v1, v2 []bgn.Ciphertext) *bgn.Ciphertext {
	var e1 []*pbc.Element
	var e2 []*pbc.Element

	size := len(v1)

	for i := 0; i < size; i++ {
		e1 = append(e1, v1[i].C)
		e2 = append(e2, v2[i].C)
	}

	return bgn.NewCiphertext(bgn_pk.Pairing.NewGT().ProdPairSlice(e1, e2), true)
}

func multiPair_Elems(bgn_pk *bgn.PublicKey, v1, v2 []*pbc.Element) *bgn.Ciphertext {
	return bgn.NewCiphertext(bgn_pk.Pairing.NewGT().ProdPairSlice(v1, v2), true)
}

// func GetSTD(nums []int64) int64 {
// 	var sum int64

// 	for _, num := range nums {
// 		sum = sum + num
// 	}

// 	l := int64(len(nums))

// 	var total int64

// 	for _, num := range nums {
// 		total = total + (((num * l) - sum) * ((num * l) - sum))
// 	}

// 	return total
// }

func makeL2(bgn_pk *bgn.PublicKey, bgn_ct *bgn.Ciphertext) *bgn.Ciphertext {
	result := bgn_pk.Pairing.NewGT().NewFieldElement()
	result.Pair(bgn_ct.C, bgn_pk.EncryptDeterministic(big.NewInt(1)).C)

	return bgn.NewCiphertext(result, true)
}

func worker(id int, bgn_pk *bgn.PublicKey, ct *bgn.Ciphertext, out_cts []bgn.Ciphertext, wg *sync.WaitGroup) {
	defer wg.Done() // Signal when the goroutine finishes
	//fmt.Printf("Worker %d starting\n", id)
	out_cts[id] = *bgn_pk.Mult(ct, ct)
	//fmt.Printf("Worker %d done\n", id)
}

func hEvalSTD(bgn_pk *bgn.PublicKey, bgn_cts []bgn.Ciphertext) *bgn.Ciphertext {
	var wg sync.WaitGroup
	wg.Add(len(bgn_cts))
	x_i_squared := make([]bgn.Ciphertext, len(bgn_cts))

	ss := time.Now()
	for i := 0; i < len(bgn_cts); i++ {
		go worker(i, bgn_pk, &bgn_cts[i], x_i_squared, &wg)
	}

	wg.Wait()
	ee := time.Since(ss)

	fmt.Printf("All workers done. Time: %.9f\n\n", ee.Seconds())

	// Compute sum of all values
	//s3 := time.Now()
	sum := bgn_pk.EncryptDeterministic(big.NewInt(0))
	//e3 := time.Since(s3)

	//fmt.Printf("Encryption Time: %.9f\n", e3.Seconds())

	//s4 := time.Now()
	term1 := makeL2(bgn_pk, bgn_pk.EncryptDeterministic(big.NewInt(0)))
	//e4 := time.Since(s4)

	//fmt.Printf("Make l2 time: %.9f\n", e4.Seconds())

	//s := time.Now()
	for i, ct := range bgn_cts {
		sum = bgn_pk.Add(sum, &ct)
		term1 = bgn_pk.Add(term1, &x_i_squared[i])
	}
	//e := time.Since(s)

	//fmt.Printf("Loop: %.9f\n", e.Seconds())

	//fmt.Println("hi")

	l := big.NewInt(int64(len(bgn_cts)))

	// Compute [(l * x) - sum]^2 for each value, compute the summation
	//total := makeL2(bgn_pk, bgn_pk.EncryptDeterministic(big.NewInt(0)))

	//s2 := time.Now()
	term1 = bgn_pk.MultConst(term1, new(big.Int).Mul(l, l))
	//e2 := time.Since(s2)
	//fmt.Printf("ell^2 mult: %.9f\n", e2.Seconds())

	// sum^2 term, the second and third term will both have a sum^2
	// -2*l*sum^2 + l*sum^2 = -l*sum^2
	//s5 := time.Now()
	term2 := bgn_pk.Mult(sum, sum)
	//e5 := time.Since(s5)
	//fmt.Printf("sum^2 mult: %.9f\n", e5.Seconds())

	term2 = bgn_pk.MultConst(term2, l)

	total := bgn_pk.Sub(term1, term2)

	//fmt.Printf("Should be an encryption of 0, val ->: %v\n", temp)

	// l := big.NewInt(int64(len(bgn_cts)))
	// for _, ct := range bgn_cts {
	// 	temp = bgn_pk.Sub(bgn_pk.MultConst(&ct, l), sum)
	// 	total = bgn_pk.Add(total, bgn_pk.Mult(temp, temp))
	// }

	return total
}

func hEvalWeightedSTD(bgn_pk *bgn.PublicKey, bgn_cts, bgn_squared []bgn.Ciphertext, weights []big.Int) *bgn.Ciphertext {
	var x_i_squared []bgn.Ciphertext
	if bgn_squared == nil {
		var wg sync.WaitGroup
		x_i_squared = make([]bgn.Ciphertext, len(bgn_cts))

		ss := time.Now()
		for i := 0; i < len(bgn_cts); i++ {
			if weights[i].Cmp(new(big.Int).SetInt64(0)) != 0 {
				wg.Add(1)
				//fmt.Printf("hi: %v\n", i)
				go worker(i, bgn_pk, &bgn_cts[i], x_i_squared, &wg)
			}
		}

		wg.Wait()
		ee := time.Since(ss)

		fmt.Printf("All workers done. Time: %.9f\n\n", ee.Seconds())
	} else {
		x_i_squared = bgn_squared
	}

	// beginning of msm block

	//start_sum := time.Now()
	max_bin_w := get_max_bin_len(weights)
	sum := batch_multiply(bgn_pk, bgn_cts, weights, max_bin_w)
	//end_sum := time.Since(start_sum)
	//fmt.Printf("MSM Sum Done. Time: %.9f\n\n", end_sum.Seconds())

	//start_wsum := time.Now()
	w_squared := make([]big.Int, len(weights))
	for i, wght := range weights {
		w_squared[i] = *new(big.Int).Mul(&wght, &wght)
	}

	max_bin_ws := get_max_bin_len(w_squared)
	term1 := batch_multiply(bgn_pk, x_i_squared, w_squared, max_bin_ws)
	//end_wsum := time.Since(start_wsum)
	//fmt.Printf("MSM Squared Sum Done. Time: %.9f\n\n", end_wsum.Seconds())

	// end of msm block

	// non-msm block
	// start_wsum := time.Now()
	// term1 := makeL2(bgn_pk, bgn_pk.EncryptDeterministic(big.NewInt(0)))
	// for i, ct := range x_i_squared {
	// 	if weights[i].Cmp(new(big.Int).SetInt64(0)) != 0 {
	// 		squared := new(big.Int).Mul(&weights[i], &weights[i])
	// 		weighted_squared := bgn_pk.MultConst(&ct, squared)
	// 		term1 = bgn_pk.Add(term1, weighted_squared)
	// 	}
	// }
	// end_wsum := time.Since(start_wsum)
	// fmt.Printf("Squared Sum Done. Time: %.9f\n\n", end_wsum.Seconds())

	// start_sum := time.Now()
	// sum := bgn_pk.EncryptDeterministic(big.NewInt(0))

	// for i, ct := range bgn_cts {
	// 	if weights[i].Cmp(new(big.Int).SetInt64(0)) != 0 {
	// 		weighted_ct := bgn_pk.MultConst(&ct, &weights[i])
	// 		sum = bgn_pk.Add(sum, weighted_ct)
	// 	}
	// }
	// end_sum := time.Since(start_sum)
	// fmt.Printf("Sum Done. Time: %.9f\n\n", end_sum.Seconds())

	// end of non-msm

	l := big.NewInt(int64(len(bgn_cts)))

	term1 = bgn_pk.MultConst(term1, new(big.Int).Mul(l, l))

	// sum^2 term, the second and third term will both have a sum^2
	// -2*l*sum^2 + l*sum^2 = -l*sum^2
	term2 := bgn_pk.Mult(sum, sum)

	term2 = bgn_pk.MultConst(term2, l)

	total := bgn_pk.Sub(term1, term2)

	return total
}

func workerSOFM(id_i, id_j int, bgn_pk *bgn.PublicKey, latent_i, latent_j []bgn.Ciphertext, out_cts [][]bgn.Ciphertext, wg *sync.WaitGroup) {
	defer wg.Done() // Signal when the goroutine finishes
	//fmt.Printf("Worker %d starting\n", id)
	out_cts[id_i][id_j] = *innerProductCT(bgn_pk, latent_i, latent_j)
	//fmt.Printf("Worker %d done\n", id)
}

func hEvalSOFM(bgn_pk *bgn.PublicKey, x_vals []big.Int, w0 *bgn.Ciphertext, weights []bgn.Ciphertext, latents [][]bgn.Ciphertext) *bgn.Ciphertext {

	var wg sync.WaitGroup
	inner_prods := make([][]bgn.Ciphertext, len(latents))
	for i := range inner_prods {
		inner_prods[i] = make([]bgn.Ciphertext, len(latents))
	}

	ss := time.Now()
	for i := 0; i < len(latents); i++ {
		if x_vals[i].Cmp(new(big.Int).SetInt64(0)) != 0 {
			for j := i + 1; j < len(latents); j++ {
				if x_vals[j].Cmp(new(big.Int).SetInt64(0)) != 0 {
					wg.Add(1)
					//fmt.Printf("hi: %v\n", i)
					go workerSOFM(i, j, bgn_pk, latents[i], latents[j], inner_prods, &wg)
				}
			}
		}
	}

	wg.Wait()
	ee := time.Since(ss)

	fmt.Printf("All workers done. Time: %.9f\n\n", ee.Seconds())

	sum := bgn_pk.EncryptDeterministic(big.NewInt(0))

	for i, ct := range weights {
		if x_vals[i].Cmp(new(big.Int).SetInt64(0)) != 0 {
			//fmt.Printf("test index: %v\n", i)
			weighted_ct := bgn_pk.MultConst(&ct, &x_vals[i])
			sum = bgn_pk.Add(sum, weighted_ct)
		}
	}

	term3 := makeL2(bgn_pk, bgn_pk.EncryptDeterministic(big.NewInt(0)))

	for i := 0; i < len(latents); i++ {
		if x_vals[i].Cmp(new(big.Int).SetInt64(0)) != 0 {
			for j := i + 1; j < len(latents); j++ {
				if x_vals[j].Cmp(new(big.Int).SetInt64(0)) != 0 {
					x_ix_j := new(big.Int).Mul(&x_vals[i], &x_vals[j])
					inner_prod_xi_xj := bgn_pk.MultConst(&inner_prods[i][j], x_ix_j)
					term3 = bgn_pk.Add(term3, inner_prod_xi_xj)
				}
			}
		}
	}

	term1 := makeL2(bgn_pk, w0)
	sum = makeL2(bgn_pk, sum)

	total := bgn_pk.Add(term1, sum)
	total = bgn_pk.Add(total, term3)

	return total
}

func rEvalSTD(bgn_pk *bgn.PublicKey, wit []big.Int, rvals []big.Int) (*big.Int, *big.Int, *big.Int) {
	var x_sum, r_sum, l big.Int
	for i, x := range wit {
		x_sum.Add(&x_sum, &x)
		r_sum.Add(&r_sum, &rvals[i])
		l.Add(&l, new(big.Int).SetInt64(1))
	}

	var g_pow, h_pow, i_pow big.Int

	for i, x := range wit {
		x_term := new(big.Int).Mul(&l, &x)
		x_term.Sub(x_term, &x_sum)

		r_term := new(big.Int).Mul(&l, &rvals[i])
		r_term.Sub(r_term, &r_sum)

		g_term := new(big.Int).Mul(x_term, x_term)
		g_pow.Add(&g_pow, g_term)

		h_term := new(big.Int).Mul(x_term, r_term)
		h_term.Mul(big.NewInt(2), h_term)
		h_pow.Add(&h_pow, h_term)

		i_term := new(big.Int).Mul(r_term, r_term)
		i_pow.Add(&i_pow, i_term)

		//fmt.Printf("\nx_term: %v\nr_term: %v\ng_pow: %v\nh_pow: %v\ni_pow:  %v\n", x_term, r_term, g_pow, h_pow, i_pow)
	}

	h_pow_mod := new(big.Int).Mod(&h_pow, bgn_pk.N)
	i_pow_mod := new(big.Int).Mod(&i_pow, bgn_pk.N)

	return &g_pow, h_pow_mod, i_pow_mod
}

func rEvalWeightedSTD(bgn_pk *bgn.PublicKey, wit, weights, rvals []big.Int) (*big.Int, *big.Int, *big.Int) {
	var x_sum, r_sum, l big.Int
	for i, x := range wit {
		weighted_x := new(big.Int).Mul(&x, &weights[i])
		weighted_r := new(big.Int).Mul(&rvals[i], &weights[i])
		x_sum.Add(&x_sum, weighted_x)
		r_sum.Add(&r_sum, weighted_r)
		l.Add(&l, new(big.Int).SetInt64(1))
	}

	var g_pow, h_pow, i_pow big.Int

	for i, x := range wit {
		x_term := new(big.Int).Mul(&l, &x)
		x_term.Mul(x_term, &weights[i])
		x_term.Sub(x_term, &x_sum)

		r_term := new(big.Int).Mul(&l, &rvals[i])
		r_term.Mul(r_term, &weights[i])
		r_term.Sub(r_term, &r_sum)

		g_term := new(big.Int).Mul(x_term, x_term)
		g_pow.Add(&g_pow, g_term)

		h_term := new(big.Int).Mul(x_term, r_term)
		h_term.Mul(big.NewInt(2), h_term)
		h_pow.Add(&h_pow, h_term)

		i_term := new(big.Int).Mul(r_term, r_term)
		i_pow.Add(&i_pow, i_term)

		//fmt.Printf("\nx_term: %v\nr_term: %v\ng_pow: %v\nh_pow: %v\ni_pow:  %v\n", x_term, r_term, g_pow, h_pow, i_pow)
	}

	h_pow_mod := new(big.Int).Mod(&h_pow, bgn_pk.N)
	i_pow_mod := new(big.Int).Mod(&i_pow, bgn_pk.N)

	return &g_pow, h_pow_mod, i_pow_mod
}

func rEvalSOFM(bgn_pk *bgn.PublicKey, w0 *big.Int, w0_r *big.Int, x_vals, weights, weight_rvals []big.Int, latents, latent_rvals [][]big.Int) (*big.Int, *big.Int, *big.Int) {
	//var weighted_x_sum, weighted_r_sum big.Int

	var x_sum, r_sum, l big.Int
	for i, x := range x_vals {
		x_weight := new(big.Int).Mul(&x, &weights[i])
		x_r_val := new(big.Int).Mul(&x, &weight_rvals[i])
		x_sum.Add(&x_sum, x_weight)
		r_sum.Add(&r_sum, x_r_val)
		l.Add(&l, new(big.Int).SetInt64(1))
	}

	var g_pow, h_pow, i_pow big.Int

	for i := 0; i < len(latents); i++ {
		if x_vals[i].Cmp(new(big.Int).SetInt64(0)) != 0 {
			for j := i + 1; j < len(latents); j++ {
				if x_vals[j].Cmp(new(big.Int).SetInt64(0)) != 0 {
					prod := new(big.Int).Mul(&x_vals[i], &x_vals[j])
					for k := 0; k < len(latents[0]); k++ {
						g_term := new(big.Int).Mul(&latents[i][k], &latents[j][k])
						g_term = g_term.Mul(g_term, prod)
						g_pow.Add(&g_pow, g_term)

						h_term_1 := new(big.Int).Mul(&latents[i][k], &latent_rvals[j][k])
						h_term_2 := new(big.Int).Mul(&latents[j][k], &latent_rvals[i][k])
						h_term := new(big.Int).Add(h_term_1, h_term_2)
						h_term = h_term.Mul(h_term, prod)
						h_pow.Add(&h_pow, h_term)

						i_term := new(big.Int).Mul(&latent_rvals[i][k], &latent_rvals[j][k])
						i_term = i_term.Mul(i_term, prod)
						i_pow.Add(&i_pow, i_term)
					}
				}
			}
		}
	}

	g_pow.Add(&g_pow, &x_sum)
	g_pow.Add(&g_pow, w0)

	h_pow.Add(&h_pow, &r_sum)
	h_pow.Add(&h_pow, w0_r)

	h_pow_mod := new(big.Int).Mod(&h_pow, bgn_pk.N)
	i_pow_mod := new(big.Int).Mod(&i_pow, bgn_pk.N)

	return &g_pow, h_pow_mod, i_pow_mod
}

func create_bgn_from_ghi(bgn_pk *bgn.PublicKey, g_pow, h_pow, i_pow *big.Int) *bgn.Ciphertext {

	// get g^(g_pow) * h^(h_pow)
	gh := bgn_pk.EncryptWithRandomness(g_pow, h_pow)

	// set i = e(h, h)
	h1 := bgn_pk.EncryptWithRandomness(big.NewInt(0), big.NewInt(1))
	h2 := h1.Copy()

	i := bgn_pk.Mult(h1, h2)

	bgn_ct := bgn_pk.Add(gh, bgn_pk.MultConst(i, i_pow))

	return bgn_ct
}

func newCryptoRandom(max *big.Int) *big.Int {
	rand, err := rand.Int(rand.Reader, max)
	if err != nil {
		log.Println(err)
	}

	return rand
}

func createModNScalar(val *big.Int) *secp256k1.ModNScalar {
	val_mod := new(big.Int).Mod(val, secp256k1.Params().P)

	var as_scalar secp256k1.ModNScalar
	as_scalar.SetByteSlice(val_mod.Bytes())
	return &as_scalar
}

func powerTwo(pow int64) *big.Int {
	pow_big := new(big.Int).SetInt64(pow)
	return new(big.Int).Exp(new(big.Int).SetInt64(2), pow_big, nil)
}

func makeZeroJacobian() *secp256k1.JacobianPoint {
	zeroField := new(secp256k1.FieldVal).SetInt(0)
	res := secp256k1.MakeJacobianPoint(zeroField, zeroField, zeroField)
	return &res
}

func xorBytes(o1, o2 [32]byte) *[32]byte {
	xor := new([32]byte)
	for i, _ := range o1 {
		xor[i] = o1[i] ^ o2[i]
	}
	return xor
}

func proveEquality(bgn_pk *bgn.PublicKey, eg_sk *secp256k1.ModNScalar, eg_pk *secp256k1.JacobianPoint, bx, bc, bf int64, wit, h_pow, i_pow *big.Int, eg_r *secp256k1.ModNScalar) *Proof {

	y_max := powerTwo(bx + bc + bf)

	y := newCryptoRandom(y_max)

	t_eg := newCryptoRandom(secp256k1.Params().P)
	t_bgn_1 := newCryptoRandom(bgn_pk.N)
	t_bgn_2 := newCryptoRandom(bgn_pk.N)

	K_bgn := create_bgn_from_ghi(bgn_pk, y, t_bgn_1, t_bgn_2)
	K_eg := ElGamalEncryptionWithRandomness(eg_sk, eg_pk, createModNScalar(y), createModNScalar(t_eg))

	c := newCryptoRandom(powerTwo(bc))
	//c = c.Mod(c, secp256k1.Params().P)

	w := new(big.Int).Mod(wit, secp256k1.Params().P)

	z := new(big.Int).Add(y, new(big.Int).Mul(c, w))
	r_eg := new(secp256k1.ModNScalar).Add2(createModNScalar(t_eg), (new(secp256k1.ModNScalar).Mul2(createModNScalar(c), eg_r)))
	r_bgn_1 := new(big.Int).Add(t_bgn_1, new(big.Int).Mul(c, h_pow))
	r_bgn_2 := new(big.Int).Add(t_bgn_2, new(big.Int).Mul(c, i_pow))

	lower_bound := powerTwo(bx + bc)
	upper_bound := powerTwo(bx + bc + bf)

	if (z.Cmp(lower_bound) == -1) || (z.Cmp(upper_bound) == 1) {
		fmt.Println("Aborting, doing another proof.")
		return proveEquality(bgn_pk, eg_sk, eg_pk, bx, bc, bf, wit, h_pow, i_pow, eg_r)
	}

	//fmt.Println("did not abort")

	return &Proof{K_bgn, K_eg, z, r_bgn_1, r_bgn_2, r_eg, c}
}

func verifyProofEquality(bgn_pk *bgn.PublicKey, eg_sk *secp256k1.ModNScalar, eg_pk *secp256k1.JacobianPoint, x_eg *ElGamalCiphertext, x_bgn *bgn.Ciphertext, pf *Proof) bool {

	lhs_bgn := create_bgn_from_ghi(bgn_pk, pf.z, pf.r_bgn_1, pf.r_bgn_2)

	//fmt.Printf("\n left hand side bgn: %v\n", lhs_bgn)

	rhs_bgn := bgn_pk.Add(bgn_pk.MultConst(x_bgn, pf.c), pf.K_bgn)

	//fmt.Printf("\nright hand side bgn: %v\n\n", rhs_bgn)

	bgn_valid := rhs_bgn.C.Equals(lhs_bgn.C)

	c_mod := createModNScalar(pf.c)

	lhs_eg := *ElGamalEncryptionWithRandomness(eg_sk, eg_pk, createModNScalar(pf.z), pf.r_eg)

	//fmt.Printf("z val: %v\n", createModNScalar(pf.z))

	//fmt.Printf("\n left hand side eg: %v\n", lhs_eg)

	constructed_ct1 := makeZeroJacobian()
	secp256k1.ScalarMultNonConst(c_mod, x_eg.ct1, constructed_ct1)
	//constructed_ct1.ToAffine()

	constructed_ct2 := makeZeroJacobian()
	secp256k1.ScalarMultNonConst(c_mod, x_eg.ct2, constructed_ct2)
	//constructed_ct2.ToAffine()

	constructed_ct_eg := ElGamalCiphertext{constructed_ct1, constructed_ct2}

	new_k_eg := pf.K_eg.Copy()
	//new_k_eg.ct1.ToAffine()

	rhs_eg := ElGamalMult(new_k_eg, &constructed_ct_eg)

	eg_valid_1 := EquivalentNonConst(lhs_eg.ct1, rhs_eg.ct1)
	eg_valid_2 := EquivalentNonConst(lhs_eg.ct2, rhs_eg.ct2)

	// fmt.Printf("\nright hand side eg: %v\n", rhs_eg)

	//fmt.Printf("are they equal: %v\n", EquivalentNonConst(lhs_eg.ct1, rhs_eg.ct1))
	//fmt.Printf("are they equal: %v\n", EquivalentNonConst(lhs_eg.ct2, rhs_eg.ct2))

	// lhs_eg.ct1.ToAffine()
	// fmt.Printf("lhs ct1.X: %v\n", lhs_eg.ct1.X.String())
	// fmt.Printf("lhs ct1.Y: %v\n", lhs_eg.ct1.Y.String())
	// fmt.Printf("lhs ct1.Z: %v\n", lhs_eg.ct1.Z.String())

	// rhs_eg.ct1.ToAffine()
	// fmt.Printf("rhs ct1.X: %v\n", rhs_eg.ct1.X.String())
	// fmt.Printf("rhs ct1.Y: %v\n", rhs_eg.ct1.Y.String())
	// fmt.Printf("rhs ct1.Z: %v\n", rhs_eg.ct1.Z.String())

	// lhs_eg.ct2.ToAffine()
	// fmt.Printf("lhs ct2.X: %v\n", lhs_eg.ct2.X.String())
	// fmt.Printf("lhs ct2.Y: %v\n", lhs_eg.ct2.Y.String())
	// fmt.Printf("lhs ct2.Z: %v\n", lhs_eg.ct2.Z.String())

	// rhs_eg.ct2.ToAffine()
	// fmt.Printf("rhs ct2.X: %v\n", rhs_eg.ct2.X.String())
	// fmt.Printf("rhs ct2.Y: %v\n", rhs_eg.ct2.Y.String())
	// fmt.Printf("rhs ct2.Z: %v\n", rhs_eg.ct2.Z.String())

	// fmt.Printf("\nbgn: %v\n", bgn_valid)
	// fmt.Printf("eg1: %v\n", eg_valid_1)
	// fmt.Printf("eg2: %v\n\n", eg_valid_2)

	return bgn_valid && eg_valid_1 && eg_valid_2
}

func proveElGamalBitCorrectness(u, v, e *secp256k1.JacobianPoint, bit uint32, beta *secp256k1.ModNScalar, bc int64) *ElGamalBitProof {

	wb := e

	neg_one := (new(secp256k1.ModNScalar).SetInt(1)).Negate()

	g_inv := makeZeroJacobian()
	secp256k1.ScalarBaseMultNonConst(neg_one, g_inv)

	wd := makeZeroJacobian()
	secp256k1.AddNonConst(wb, g_inv, wd)

	if bit == 1 {
		temp := makeZeroJacobian()
		temp.Set(wb)
		wb.Set(wd)
		wd.Set(temp)
	}

	//u := eg_ct.ct1
	//e := eg_ct.ct2
	//v := makeZeroJacobain()
	//secp256k1.ScalarMultNonConst(eg_r, eg_pk, v)

	// ROUND 1: generate v_t0, w_t0, v_t1, w_t1

	// sample for the proof for real ciphertext encrypting bit b
	beta_tb := createModNScalar(newCryptoRandom(secp256k1.Params().P))

	v_tb := makeZeroJacobian()
	secp256k1.ScalarBaseMultNonConst(beta_tb, v_tb)

	w_tb := makeZeroJacobian()
	secp256k1.ScalarMultNonConst(beta_tb, u, w_tb)

	// simulate the transcript for 1-b ciphertext
	cd := createModNScalar(newCryptoRandom(new(big.Int).SetInt64(int64(math.Pow(2, float64(bc))))))
	beta_zd := createModNScalar(newCryptoRandom(secp256k1.Params().P))

	neg_cd := (new(secp256k1.ModNScalar).Set(cd)).Negate()

	v_cd_inv := makeZeroJacobian()
	secp256k1.ScalarMultNonConst(neg_cd, v, v_cd_inv)

	wd_cd_inv := makeZeroJacobian()
	secp256k1.ScalarMultNonConst(neg_cd, wd, wd_cd_inv)

	v_td := makeZeroJacobian()
	secp256k1.ScalarBaseMultNonConst(beta_zd, v_td)
	secp256k1.AddNonConst(v_td, v_cd_inv, v_td)

	w_td := makeZeroJacobian()
	secp256k1.ScalarMultNonConst(beta_zd, u, w_td)
	secp256k1.AddNonConst(w_td, wd_cd_inv, w_td)

	// ROUND 2: verifier samples challenge c

	c := createModNScalar(newCryptoRandom(new(big.Int).SetInt64(int64(math.Pow(2, float64(bc))))))

	// ROUND 3: prover computes beta_zb

	cb := new(secp256k1.ModNScalar).SetInt(0)
	cb.SetBytes(xorBytes(c.Bytes(), cd.Bytes()))

	beta_zb := new(secp256k1.ModNScalar).Add2(beta_tb, new(secp256k1.ModNScalar).Mul2(beta, cb))

	// do this so that the ciphertext encrypting 1 is always second in the ordering of the proof list
	if bit == 1 {
		return &ElGamalBitProof{u, v, wd, wb, v_td, w_td, v_tb, w_tb, c, cd, beta_zd, beta_zb}
	}

	return &ElGamalBitProof{u, v, wb, wd, v_tb, w_tb, v_td, w_td, c, cb, beta_zb, beta_zd}

}

func verifyProofBitElGamal(pf *ElGamalBitProof) bool {

	// setup

	c1 := new(secp256k1.ModNScalar).SetInt(0)
	c1.SetBytes(xorBytes(pf.c.Bytes(), pf.c0.Bytes()))

	// check 1

	lhs_g_1 := makeZeroJacobian()
	secp256k1.ScalarBaseMultNonConst(pf.beta_z0, lhs_g_1)

	v_c0 := makeZeroJacobian()
	secp256k1.ScalarMultNonConst(pf.c0, pf.v, v_c0)

	rhs_g_1 := makeZeroJacobian()
	secp256k1.AddNonConst(pf.v_t0, v_c0, rhs_g_1)

	g_1_valid := EquivalentNonConst(lhs_g_1, rhs_g_1)

	// check 2

	lhs_g_2 := makeZeroJacobian()
	secp256k1.ScalarBaseMultNonConst(pf.beta_z1, lhs_g_2)

	v_c1 := makeZeroJacobian()
	secp256k1.ScalarMultNonConst(c1, pf.v, v_c1)

	rhs_g_2 := makeZeroJacobian()
	secp256k1.AddNonConst(pf.v_t1, v_c1, rhs_g_2)

	g_2_valid := EquivalentNonConst(lhs_g_2, rhs_g_2)

	// check 3

	lhs_u_1 := makeZeroJacobian()
	secp256k1.ScalarMultNonConst(pf.beta_z0, pf.u, lhs_u_1)

	w_c0 := makeZeroJacobian()
	secp256k1.ScalarMultNonConst(pf.c0, pf.w_0, w_c0)

	rhs_u_1 := makeZeroJacobian()
	secp256k1.AddNonConst(pf.w_t0, w_c0, rhs_u_1)

	u_1_valid := EquivalentNonConst(lhs_u_1, rhs_u_1)

	// check 4

	lhs_u_2 := makeZeroJacobian()
	secp256k1.ScalarMultNonConst(pf.beta_z1, pf.u, lhs_u_2)

	w_c1 := makeZeroJacobian()
	secp256k1.ScalarMultNonConst(c1, pf.w_1, w_c1)

	rhs_u_2 := makeZeroJacobian()
	secp256k1.AddNonConst(pf.w_t1, w_c1, rhs_u_2)

	u_2_valid := EquivalentNonConst(lhs_u_2, rhs_u_2)

	//fmt.Printf("\nfour checks (g1, g2, u1, u2): %v, %v, %v, %v.\n", g_1_valid, g_2_valid, u_1_valid, u_2_valid)
	//fmt.Printf("g_1_valid: %v\n", g_1_valid)
	//fmt.Printf("g_2_valid: %v\n", g_2_valid)
	//fmt.Printf("u_1_valid: %v\n", u_1_valid)
	//fmt.Printf("u_2_valid: %v\n", u_2_valid)

	// returns true iff all checks pass
	return g_1_valid && g_2_valid && u_1_valid && u_2_valid
}
