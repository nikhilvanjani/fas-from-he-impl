package bgn_fas

import (
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/sachaservan/bgn"
)

const run_test_op = false
const run_bgn_enc = false
const run_bgn_hev = false

const myKEYBITS = 1024
const myPOLYBASE = 3
const myMSGSPACE = 1021 // message space for polynomial coefficients
const myFPSCALEBASE = 3
const myFPPREC = 0.0001
const myDET = true // deterministic ops

func myMakeL2(bgn_pk *bgn.PublicKey, bgn_ct *bgn.Ciphertext) *bgn.Ciphertext {
	result := bgn_pk.Pairing.NewGT().NewFieldElement()
	result.Pair(bgn_ct.C, bgn_pk.EncryptDeterministic(big.NewInt(1)).C)

	return bgn.NewCiphertext(result, true)
}

func TestOperationRunTimes(t *testing.T) {

	if run_test_op {
		pk, sk, err := bgn.NewKeyGen(myKEYBITS, big.NewInt(myMSGSPACE), myPOLYBASE, myFPSCALEBASE, myFPPREC, myDET)
		if err != nil {
			t.Fatalf("%v", err)
		}

		pk.SetupDecryption(sk)

		num_trials := 1000

		fmt.Printf("Averages over %v trials\n", num_trials)

		total_group_exp := float64(0)
		for i := 0; i < num_trials; i++ {
			a := newCryptoRandom(pk.N)

			g := pk.EncryptDeterministic(newCryptoRandom(pk.N))
			s := time.Now()
			pk.MultConst(g, a)
			e := time.Since(s)

			//fmt.Printf("group exp: %.9f\n", e.Seconds())

			total_group_exp = total_group_exp + e.Seconds()
		}
		fmt.Printf("Group   exponentiation: %.9f\n", total_group_exp/float64(num_trials))

		total_group_op := float64(0)
		for i := 0; i < num_trials; i++ {

			a := newCryptoRandom(pk.N)
			b := newCryptoRandom(pk.N)

			g_a := pk.EncryptDeterministic(a)
			g_b := pk.EncryptDeterministic(b)

			s := time.Now()
			pk.Add(g_a, g_b)
			e := time.Since(s)

			//fmt.Printf("group op: %.9f\n", e.Seconds())

			total_group_op = total_group_op + e.Seconds()
		}
		fmt.Printf("Group        operation: %.9f\n", total_group_op/float64(num_trials))

		total_group_exp_target := float64(0)
		for i := 0; i < num_trials; i++ {
			a := newCryptoRandom(pk.N)

			g_T := myMakeL2(pk, pk.EncryptDeterministic(newCryptoRandom(pk.N)))

			s := time.Now()
			pk.MultConst(g_T, a)
			e := time.Since(s)

			//fmt.Printf("group exp: %.9f\n", e.Seconds())

			total_group_exp_target = total_group_exp_target + e.Seconds()
		}
		fmt.Printf("Group t exponentiation: %.9f\n", total_group_exp_target/float64(num_trials))

		total_group_op_target := float64(0)
		for i := 0; i < num_trials; i++ {

			a := newCryptoRandom(pk.N)
			b := newCryptoRandom(pk.N)

			g_a := makeL2(pk, pk.EncryptDeterministic(a))
			g_b := makeL2(pk, pk.EncryptDeterministic(b))

			s := time.Now()
			pk.Add(g_a, g_b)
			e := time.Since(s)

			//fmt.Printf("group op: %.9f\n", e.Seconds())

			total_group_op_target = total_group_op_target + e.Seconds()
		}
		fmt.Printf("Group t      operation: %.9f\n", total_group_op_target/float64(num_trials))

		total_group_pair := float64(0)
		for i := 0; i < num_trials; i++ {

			a := newCryptoRandom(pk.N)
			b := newCryptoRandom(pk.N)

			g_a := pk.EncryptDeterministic(a)
			g_b := pk.EncryptDeterministic(b)

			s := time.Now()
			pk.Mult(g_a, g_b)
			e := time.Since(s)

			//fmt.Printf("group pair: %.9f\n", e.Seconds())

			total_group_pair = total_group_pair + e.Seconds()
		}

		fmt.Printf("Group          pairing: %.9f\n", total_group_pair/float64(num_trials))

		// a := newCryptoRandom(secp256k1.Params().P)
		// s_exp_source := time.Now()
		// g_a := pk.EncryptDeterministic(a)
		// e_exp_source := time.Since(s_exp_source)

		// fmt.Printf("g^a: %v\n", g_a)
		// fmt.Printf("time: %.9f\n\n", e_exp_source.Seconds())

		// b := newCryptoRandom(secp256k1.Params().P)
		// g_b := pk.EncryptDeterministic(b)
		// s_homo_add := time.Now()
		// g_a_plus_b := pk.Add(g_a, g_b)
		// e_homo_add := time.Since(s_homo_add)

		// fmt.Printf("g^(a+b): %v\n", g_a_plus_b)
		// fmt.Printf("time: %.9f\n\n", e_homo_add.Seconds())

		// s_homo_scalar_mult := time.Now()
		// g_ab := pk.MultConst(g_a, b)
		// e_homo_scalar_mult := time.Since(s_homo_scalar_mult)

		// fmt.Printf("g^(ab): %v\n", g_ab)
		// fmt.Printf("time: %.9f\n\n", e_homo_scalar_mult.Seconds())

		// s_pairing := time.Now()
		// g_a_pair_g_b := pk.Mult(g_a, g_b)
		// e_pairing := time.Since(s_pairing)

		// fmt.Printf("pairing g^a, g^b: %v\n", g_a_pair_g_b)
		// fmt.Printf("time: %.9f\n\n", e_pairing.Seconds())

		// g_T := myMakeL2(pk, pk.EncryptDeterministic(big.NewInt(1)))
		// a2 := newCryptoRandom(secp256k1.Params().P)

		// s_l2_exp := time.Now()
		// g_T_a2 := pk.MultConst(g_T, a2)
		// e_l2_exp := time.Since(s_l2_exp)

		// fmt.Printf("g_T^(a2): %v\n", g_T_a2)
		// fmt.Printf("time: %.9f\n\n", e_l2_exp.Seconds())

		// b2 := newCryptoRandom(secp256k1.Params().P)
		// g_T_b2 := pk.MultConst(g_T, b2)

		// s_l2_homo_add := time.Now()
		// g_T_a2_plus_b2 := pk.Add(g_T_a2, g_T_b2)
		// e_l2_homo_add := time.Since(s_l2_homo_add)

		// fmt.Printf("g_T^(a2+b2): %v\n", g_T_a2_plus_b2)
		// fmt.Printf("time: %.9f\n\n", e_l2_homo_add.Seconds())

		// s_l2_homo_scalar_mult := time.Now()
		// g_T_a2b2 := pk.MultConst(g_T_a2, b2)
		// e_l2_homo_scalar_mult := time.Since(s_l2_homo_scalar_mult)

		// fmt.Printf("g_T^(a2b2): %v\n", g_T_a2b2)
		// fmt.Printf("time: %.9f\n\n", e_l2_homo_scalar_mult.Seconds())
	}
}

func TestEncryptDecrypt(t *testing.T) {

	if run_bgn_enc {

		fmt.Printf("%v\nTesting BGN Implementation\n\n", strings.Repeat("-", 100))

		pk, sk, err := bgn.NewKeyGen(myKEYBITS, big.NewInt(myMSGSPACE), myPOLYBASE, myFPSCALEBASE, myFPPREC, myDET)
		if err != nil {
			t.Fatalf("%v", err)
		}

		pk.SetupDecryption(sk)

		fmt.Println("Encrypting secret value 100 with randomness 200: ")
		ct := pk.EncryptWithRandomness(big.NewInt(100), big.NewInt(200))
		//fmt.Printf("Ciphertext: %v", ct)
		fmt.Printf("In the Target Group?: %v\n", ct.L2)

		wit, _ := sk.Decrypt(ct, pk)

		fmt.Printf("Decrypted Witness: %v\n\n", wit.String())

		fmt.Println("Encrypting secret value 3 with randomness 123: ")
		ct2 := pk.EncryptWithRandomness(big.NewInt(3), big.NewInt(123))
		//fmt.Printf("Ciphertext: %v", ct2)
		fmt.Printf("In the Target Group?: %v\n", ct2.L2)

		wit2, _ := sk.Decrypt(ct2, pk)

		fmt.Printf("Decrypted Witness: %v\n\n", wit2.String())

		fmt.Printf("Homomorphic Addition of the two ciphertexts encrypting 100 and 3:\n")
		ct3 := pk.Add(ct, ct2)
		//fmt.Printf("Ciphertext: %v", ct3)
		fmt.Printf("In the Target Group?: %v\n", ct3.L2)

		wit3, _ := sk.Decrypt(ct3, pk)
		fmt.Printf("Decrypted Witness: %v\n\n", wit3.String())

		ct3_test := pk.EncryptWithRandomness(big.NewInt(103), big.NewInt(323))
		fmt.Print("Checking if Randomness can be tracked:\n")
		fmt.Print("Encrypting secret value with 103 with randomness 323:\n")
		//fmt.Printf("Ciphertext: %v", ct3_test)
		fmt.Printf("In the Target Group?: %v\n", ct3_test.L2)
		wit3_test, _ := sk.Decrypt(ct3_test, pk)
		fmt.Printf("Decrypted Witness: %v\n\n", wit3_test.String())

		fmt.Printf("Homomorphic Multiplication of the two ciphertexts encrypting 100 and 3:\n")
		ct4 := pk.Mult(ct, ct2)
		//fmt.Printf("Ciphertext: %v", ct4)
		fmt.Printf("In the Target Group?: %v\n", ct4.L2)

		wit4, _ := sk.Decrypt(ct4, pk)

		fmt.Printf("Decrypted Witness: %v\n\n", wit4.String())

		fmt.Printf("%v\n\n", strings.Repeat("-", 100))
	}

}

func TestHEvalSTD(t *testing.T) {

	if run_bgn_hev {
		pk, sk, err := bgn.NewKeyGen(myKEYBITS, big.NewInt(myMSGSPACE), myPOLYBASE, myFPSCALEBASE, myFPPREC, myDET)
		if err != nil {
			t.Fatalf("%v", err)
		}

		pk.SetupDecryption(sk)

		//fmt.Println("Considering data points: {1,0,1,0,1}:")
		vals := [5]big.Int{*big.NewInt(1), *big.NewInt(0), *big.NewInt(1), *big.NewInt(0), *big.NewInt(1)}
		var cts []bgn.Ciphertext

		//fmt.Println("Encrypting...")
		for i, val := range vals {
			cts = append(cts, *pk.EncryptWithRandomness(&val, big.NewInt(int64(i))))
		}

		//fmt.Println("Homomorphic Evaluation...")
		res := HEvalSTD(pk, cts)

		//fmt.Printf("hEval Ciphertext: %v", res)
		//fmt.Printf("In the Target Group?: %v\n", res.L2)
		wit, _ := sk.Decrypt(res, pk)
		wit.IsInt64()
		//fmt.Printf("Decrypted Witness (should be 30): %v\n\n", wit.String())
	}
}

func MakeL2(pk *bgn.PublicKey, ct *bgn.Ciphertext) *bgn.Ciphertext {
	result := pk.Pairing.NewGT().NewFieldElement()
	result.Pair(ct.C, pk.EncryptDeterministic(big.NewInt(1)).C)

	return bgn.NewCiphertext(result, true)
}

func HEvalSTD(pk *bgn.PublicKey, data []bgn.Ciphertext) *bgn.Ciphertext {
	// Compute sum of all values
	sum := pk.EncryptDeterministic(big.NewInt(0))
	for _, ct := range data {
		sum = pk.Add(sum, &ct)
	}

	// Compute [(l * x) - sum]^2 for each value, compute the summation
	total := MakeL2(pk, pk.EncryptDeterministic(big.NewInt(0)))
	temp := pk.EncryptDeterministic(big.NewInt(0))

	temp.Copy()
	//fmt.Printf("Should be an encryption of 0, val ->: %v\n", temp)

	l := big.NewInt(int64(len(data)))
	for _, ct := range data {
		temp = pk.Sub(pk.MultConst(&ct, l), sum)
		total = pk.Add(total, pk.Mult(temp, temp))
	}

	return total
}
