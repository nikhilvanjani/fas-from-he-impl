package bgn_fas

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

const run_eg_test = false
const run_secp256k1_test = false

func TestElGamalSignature(t *testing.T) {
	if run_eg_test {
		tests := []struct {
			name string // test description
		}{{
			name: "testing",
		}}

		for _, test := range tests {
			t.Log(test.name)

			var SK *secp256k1.ModNScalar
			var PK *secp256k1.JacobianPoint

			SK, PK = ElGamalKeyGen(0)

			msg := InitRandModNScalar(5)

			beta, _ := GetRandModNScalar(5)

			ct := ElGamalEncryptionWithRandomness(SK, PK, msg, beta)

			fmt.Printf("%v\nTesting ElGamal Implementation\n", strings.Repeat("-", 100))

			//fmt.Printf("\n\n%v\nFirst Ciphertext (encrypting 5)\n\nct1: %v\nct2: %v\n\n", strings.Repeat("-", 100), ct.ct1, ct.ct2)
			fmt.Printf("\nFirst Ciphertext (encrypting 5)\n\n")

			out := ElGamalDecrypt(SK, PK, ct)

			str := strconv.FormatUint(uint64(out), 10)

			//fmt.Printf("Decrypted Value: %v\n%v\n", str, strings.Repeat("-", 100))
			fmt.Printf("Decrypted Value: %v\n", str)

			msg2 := InitRandModNScalar(10)

			beta2, _ := GetRandModNScalar(10)

			oct := ElGamalEncryptionWithRandomness(SK, PK, msg2, beta2)

			//fmt.Printf("\n%v\nSecond Ciphertext (encrypting 10)\n\nct1: %v\nct2: %v\n\n", strings.Repeat("-", 100), oct.ct1, oct.ct2)
			fmt.Printf("\nSecond Ciphertext (encrypting 10)\n\n")

			out2 := ElGamalDecrypt(SK, PK, oct)

			str2 := strconv.FormatUint(uint64(out2), 10)

			//fmt.Printf("Decrypted Value: %v\n%v\n", str2, strings.Repeat("-", 100))
			fmt.Printf("Decrypted Value: %v\n", str2)

			res := ElGamalMult(ct, oct)

			//fmt.Printf("\n%v\nHomomorphically Evaluated Ciphertext (first + second) \n\nct1: %v\nct2: %v\n\n", strings.Repeat("-", 100), res.ct1, res.ct2)
			fmt.Printf("\nHomomorphically Evaluated Ciphertext (first + second)\n\n")

			out3 := ElGamalDecrypt(SK, PK, res)

			str3 := strconv.FormatUint(uint64(out3), 10)

			//fmt.Printf("Decrypted Value: %v\n%v\n\n", str3, strings.Repeat("-", 100))
			fmt.Printf("Decrypted Value: %v\n", str3)

			fmt.Printf("%v\n\n\n", strings.Repeat("-", 100))

			//t.Log("testing")
		}
	}
}

func TestSecp256k1(t *testing.T) {
	if run_secp256k1_test {

		num_trials := 1000

		total_group_exp := float64(0)
		for i := 0; i < num_trials; i++ {

			a := createModNScalar(newCryptoRandom(secp256k1.Params().P))

			//fmt.Printf("a: %v\n", a.String())

			g_a := makeZeroJacobian()

			s := time.Now()
			secp256k1.ScalarBaseMultNonConst(a, g_a)
			e := time.Since(s)

			//fmt.Printf("group exp: %.9f\n", e.Seconds())

			total_group_exp = total_group_exp + e.Seconds()
		}

		total_group_op := float64(0)
		for i := 0; i < num_trials; i++ {

			a := createModNScalar(newCryptoRandom(secp256k1.Params().P))
			b := createModNScalar(newCryptoRandom(secp256k1.Params().P))

			//fmt.Printf("a: %v\n", a.String())
			//fmt.Printf("b: %v\n", b.String())

			var g_a, g_b, res *secp256k1.JacobianPoint

			g_a = makeZeroJacobian()
			g_b = makeZeroJacobian()
			res = makeZeroJacobian()

			secp256k1.ScalarBaseMultNonConst(a, g_a)
			secp256k1.ScalarBaseMultNonConst(b, g_b)

			s := time.Now()
			secp256k1.AddNonConst(g_a, g_b, res)
			e := time.Since(s)

			//fmt.Printf("group op: %.9f\n", e.Seconds())

			total_group_op = total_group_op + e.Seconds()
		}

		fmt.Printf("Averages over %v trials\n", num_trials)
		fmt.Printf("Group      operation: %.9f\n", total_group_op/float64(num_trials))
		fmt.Printf("Group exponentiation: %.9f\n", total_group_exp/float64(num_trials))

	}
}
