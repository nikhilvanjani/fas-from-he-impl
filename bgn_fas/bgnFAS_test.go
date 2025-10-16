package bgn_fas

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/sachaservan/bgn"
)

const run_simple = false
const run_bgn = false
const run_wsd = true
const run_sofm = false
const run_bitpf = false

const KEYBITS = 1024
const POLYBASE = 3
const MSGSPACE = 1021 // message space for polynomial coefficients
const FPSCALEBASE = 3
const FPPREC = 0.0001
const DET = true // deterministic ops

func getColor(event time.Duration) string {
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

func TestFASSimple(t *testing.T) {
	if run_simple {
		bx := int64(180)
		bc := int64(64)
		bf := int64(8)

		fmt.Printf("%v\nA simple example to prove that FAS works (new vars)\n\n", strings.Repeat("-", 100))

		bgn_pk, bgn_sk, _ := bgn.NewKeyGen(KEYBITS, big.NewInt(MSGSPACE), POLYBASE, FPSCALEBASE, FPPREC, DET)

		bgn_pk.SetupDecryption(bgn_sk)

		fmt.Println("Considering data points: {1,0,1,0,1}:")
		vals := []big.Int{*new(big.Int).SetInt64(1), *new(big.Int).SetInt64(0), *new(big.Int).SetInt64(1), *new(big.Int).SetInt64(0), *new(big.Int).SetInt64(1)}

		bgn_cts, bgn_rs := adgen(bgn_pk, vals)

		weights := generate_1_weights(5)

		eg_sk, eg_pk, eg_cts, eg_pfs, pfs := fpSign1(bgn_pk, bgn_rs, vals, weights, bx, bc, bf)

		passed1 := fpVerify1(bgn_pk, bgn_cts, nil, weights, eg_sk, eg_pk, eg_cts, eg_pfs, pfs)

		if passed1 {
			fmt.Printf("fpVerify1: \033[32mPASSED\033[0m\n")
		} else {
			fmt.Printf("fpVerify1: \033[31mFAILED\033[0m\n")
		}

		sch_sk, sch_vk := normalSchnorrKeyGen(33)

		m, _ := hex.DecodeString("c301ba9de5d6053caad9f5eb46523f007702add2c62fa39de03146a36b8026b7")

		pre_sig := fpSign2(sch_sk, sch_vk, m, eg_pk)

		passed2 := fpVerify2(sch_vk, m, eg_pk, pre_sig)

		if passed2 {
			fmt.Printf("fpVerify2: \033[32mPASSED\033[0m\n")
		} else {
			fmt.Printf("fpVerify2: \033[31mFAILED\033[0m\n")
		}

		sig := adapt(sch_vk, m, eg_sk, pre_sig)

		passed3 := normalSchnorrVerify(sch_vk, sig, m)

		if passed3 {
			fmt.Printf("adapted verify: \033[32mPASSED\033[0m\n\n")
		} else {
			fmt.Printf("adapted verify: \033[31mFAILED\033[0m\n\n")
		}

		std := fExt(eg_pk, pre_sig, sig, eg_cts)

		fmt.Printf("Extracted value for f(wit): %v\n", std)

		correct := GetSTD(vals)

		fmt.Printf("Extraction correct? %v\n", (correct.Cmp(&std) == 0))

		fmt.Printf("%v\n\n\n", strings.Repeat("-", 100))
	}
}

// OLD GENERATION METHODS
//  var vals []big.Int
// for i := 0; i < data_size; i++ {
// 	vals = append(vals, *newCryptoRandom(big.NewInt(int64(wit_size))))
// }

// //fmt.Printf("Generated! ---> [%v, %v, ..., %v, %v]\n\n", vals[0], vals[1], vals[2], vals[3])

// //fmt.Printf("%v\n\n", vals)

// fmt.Printf("Starting AdGen...\n")
// s2 := time.Now()
// bgn_cts, bgn_rs := adgen(bgn_pk, vals)
// e2 := time.Since(s2)
// fmt.Printf("AdGen Done!\n\n")

func TestFAS(t *testing.T) {

	if run_bgn {
		data_size := 100
		wit_size := 10000000
		bx := int64(180)
		bc := int64(64)
		bf := int64(8)

		fmt.Printf("%v\nRunning FAS on database (%v entries, %v max size ) \n\n", strings.Repeat("-", 100), data_size, wit_size)
		fmt.Printf("Function of choice: standard deviation of dataset\n\n")

		fmt.Printf("bx: %v\n", bx)
		fmt.Printf("bc: %v\n", bc)
		fmt.Printf("bf: %v\n", bf)

		s1 := time.Now()
		bgn_pk, bgn_sk, _ := bgn.NewKeyGen(KEYBITS, big.NewInt(MSGSPACE), POLYBASE, FPSCALEBASE, FPPREC, DET)
		e1 := time.Since(s1)

		bgn_pk.SetupDecryption(bgn_sk)

		fmt.Printf("\nGenerating %v data points ...\n", data_size)

		vals := dummy_gen(int64(data_size), int64(wit_size))

		fmt.Printf("Generated! ---> [%v, %v, ..., %v, %v]\n\n", vals[0], vals[1], vals[2], vals[3])

		fmt.Printf("Starting AdGen...\n")
		s2 := time.Now()
		bgn_cts, bgn_squares, bgn_rs := dummy_adgen(bgn_pk, vals, false)
		e2 := time.Since(s2)
		fmt.Printf("AdGen Done!\n\n")

		fmt.Printf("Generated! ---> [%v, %v, ..., %v, %v]\n\n", bgn_cts[0], bgn_cts[1], bgn_cts[2], bgn_cts[3])
		fmt.Printf("Generated! ---> [%v, %v, ..., %v, %v]\n\n", bgn_rs[0], bgn_rs[1], bgn_rs[2], bgn_rs[3])

		weights := generate_1_weights(int64(data_size))

		fmt.Printf("Starting fpSign1...\n")
		s3 := time.Now()
		eg_sk, eg_pk, eg_cts, eg_pfs, pfs := fpSign1(bgn_pk, bgn_rs, vals, weights, bx, bc, bf)
		e3 := time.Since(s3)
		fmt.Printf("fpSign1 Done!\n\n")

		fmt.Printf("Starting fpVerify1...\n")
		s4 := time.Now()
		passed1 := fpVerify1(bgn_pk, bgn_cts, bgn_squares, weights, eg_sk, eg_pk, eg_cts, eg_pfs, pfs)
		e4 := time.Since(s4)

		if passed1 {
			fmt.Printf("fpVerify1 Done! ---> \033[32mPASSED\033[0m\n\n")
		} else {
			fmt.Printf("fpVerify1 Done! ---> \033[31mFAILED\033[0m\n\n")
		}

		sch_sk, sch_vk := normalSchnorrKeyGen(33)

		m, _ := hex.DecodeString("c301ba9de5d6053caad9f5eb46523f007702add2c62fa39de03146a36b8026b7")

		fmt.Printf("Starting fpSign2...\n")
		s5 := time.Now()
		pre_sig := fpSign2(sch_sk, sch_vk, m, eg_pk)
		e5 := time.Since(s5)
		fmt.Printf("fpSign2 Done!\n\n")

		fmt.Printf("Starting fpVerify2...\n")
		s6 := time.Now()
		passed2 := fpVerify2(sch_vk, m, eg_pk, pre_sig)
		e6 := time.Since(s6)

		if passed2 {
			fmt.Printf("fpVerify2 Done! ---> \033[32mPASSED\033[0m\n\n")
		} else {
			fmt.Printf("fpVerify2 Done! ---> \033[31mFAILED\033[0m\n\n")
		}

		fmt.Printf("Starting adapt...\n")
		s7 := time.Now()
		sig := adapt(sch_vk, m, eg_sk, pre_sig)
		e7 := time.Since(s7)
		fmt.Printf("adapt Done!\n\n")

		fmt.Printf("Starting verify...\n")
		s8 := time.Now()
		passed3 := normalSchnorrVerify(sch_vk, sig, m)
		e8 := time.Since(s8)

		if passed3 {
			fmt.Printf("verify Done! ---> \033[32mPASSED\033[0m\n\n")
		} else {
			fmt.Printf("verify Done! ---> \033[31mFAILED\033[0m\n\n")
		}

		fmt.Printf("Starting fExt...\n")
		s9 := time.Now()
		std := fExt(eg_pk, pre_sig, sig, eg_cts)
		e9 := time.Since(s9)

		fmt.Printf("extracted value: %v\n", std)

		correct := GetWeightedSTD(vals, weights)
		fmt.Printf("  correct value: %v\n", correct)

		if correct.Cmp(&std) == 0 {
			fmt.Printf("fExt Done! ---> \033[32mPASSED\033[0m\n\n")
		} else {
			fmt.Printf("fExt Done! ---> \033[31mFAILED\033[0m\n\n")
		}

		fmt.Printf("Run Time for database (%v entries, %v max size):\n", data_size, wit_size)
		fmt.Printf("%vbgn kgen: %.9f\033[0m\n", getColor(e1), e1.Seconds())
		fmt.Printf("%v   adgen: %.9f\033[0m\n", getColor(e2), e2.Seconds())
		fmt.Printf("%v fpSign1: %.9f\033[0m\n", getColor(e3), e3.Seconds())
		fmt.Printf("%v fpVrfy1: %.9f\033[0m\n", getColor(e4), e4.Seconds())
		fmt.Printf("%v fpSign2: %.9f\033[0m\n", getColor(e5), e5.Seconds())
		fmt.Printf("%v fpVrfy2: %.9f\033[0m\n", getColor(e6), e6.Seconds())
		fmt.Printf("%v   adapt: %.9f\033[0m\n", getColor(e7), e7.Seconds())
		fmt.Printf("%v    vrfy: %.9f\033[0m\n", getColor(e8), e8.Seconds())
		fmt.Printf("%v    fext: %.9f\033[0m\n", getColor(e9), e9.Seconds())
		fmt.Printf("---------------------\n")
		tl := e1 + e2 + e3 + e4 + e5 + e6 + e7 + e8 + e9
		fmt.Printf("%v   total: %.9f\033[0m\n", getColor(tl), tl.Seconds())
		fmt.Printf("%v\n\n\n", strings.Repeat("-", 100))
	}
}

func TestFASWSTD(t *testing.T) {
	if run_wsd {
		// data_size := 10
		//data_size_values := []int{100000, 1000000}
		data_size_values := []int{1, 10, 100, 1000, 10000, 100000, 1000000, 10000000}
		// data_size_values := []int{100000}
		// data_size_values := []int{1000000}
		// data_size_values := []int{10000000}
		for _, data_size := range data_size_values {
			wit_size := 1000
			bx := int64(180)
			bc := int64(64)
			bf := int64(8)

			fmt.Printf("%v\nRunning FAS on database (%v entries, %v max size ) \n\n", strings.Repeat("-", 100), data_size, wit_size)
			fmt.Printf("Function of choice: weighted standard deviation of dataset\n\n")

			fmt.Printf("bx: %v\n", bx)
			fmt.Printf("bc: %v\n", bc)
			fmt.Printf("bf: %v\n", bf)

			s1 := time.Now()
			bgn_pk, bgn_sk, _ := bgn.NewKeyGen(KEYBITS, big.NewInt(MSGSPACE), POLYBASE, FPSCALEBASE, FPPREC, DET)
			e1 := time.Since(s1)

			bgn_pk.SetupDecryption(bgn_sk)

			fmt.Printf("\nGenerating %v data points ...\n", data_size)

			vals := dummy_gen(int64(data_size), int64(wit_size))

			//fmt.Printf("Generated! ---> [%v, %v, ..., %v, %v]\n\n", vals[0], vals[1], vals[2], vals[3])

			fmt.Printf("Starting AdGen...\n")
			s2 := time.Now()
			bgn_cts, bgn_cts_squared, bgn_rs := dummy_adgen(bgn_pk, vals, true)
			e2 := time.Since(s2)
			fmt.Printf("AdGen Done!\n\n")

			//fmt.Printf("Generated! ---> [%v, %v, ..., %v, %v]\n\n", bgn_cts[0], bgn_cts[1], bgn_cts[2], bgn_cts[3])
			//fmt.Printf("Generated! ---> [%v, %v, ..., %v, %v]\n\n", bgn_rs[0], bgn_rs[1], bgn_rs[2], bgn_rs[3])

			weights := generate_weights(int64(data_size), 10000)

			//fmt.Printf("weights: %v\n", weights)

			fmt.Printf("Starting fpSign1...\n")
			s3 := time.Now()
			eg_sk, eg_pk, eg_cts, eg_pfs, pfs := fpSign1(bgn_pk, bgn_rs, vals, weights, bx, bc, bf)
			e3 := time.Since(s3)
			fmt.Printf("fpSign1 Done!\n\n")

			fmt.Printf("Starting fpVerify1...\n")
			s4 := time.Now()
			passed1 := fpVerify1(bgn_pk, bgn_cts, bgn_cts_squared, weights, eg_sk, eg_pk, eg_cts, eg_pfs, pfs)
			e4 := time.Since(s4)

			if passed1 {
				fmt.Printf("fpVerify1 Done! ---> \033[32mPASSED\033[0m\n\n")
			} else {
				fmt.Printf("fpVerify1 Done! ---> \033[31mFAILED\033[0m\n\n")
			}

			sch_sk, sch_vk := normalSchnorrKeyGen(33)

			m, _ := hex.DecodeString("c301ba9de5d6053caad9f5eb46523f007702add2c62fa39de03146a36b8026b7")

			fmt.Printf("Starting fpSign2...\n")
			s5 := time.Now()
			pre_sig := fpSign2(sch_sk, sch_vk, m, eg_pk)
			e5 := time.Since(s5)
			fmt.Printf("fpSign2 Done!\n\n")

			fmt.Printf("Starting fpVerify2...\n")
			s6 := time.Now()
			passed2 := fpVerify2(sch_vk, m, eg_pk, pre_sig)
			e6 := time.Since(s6)

			if passed2 {
				fmt.Printf("fpVerify2 Done! ---> \033[32mPASSED\033[0m\n\n")
			} else {
				fmt.Printf("fpVerify2 Done! ---> \033[31mFAILED\033[0m\n\n")
			}

			fmt.Printf("Starting adapt...\n")
			s7 := time.Now()
			sig := adapt(sch_vk, m, eg_sk, pre_sig)
			e7 := time.Since(s7)
			fmt.Printf("adapt Done!\n\n")

			fmt.Printf("Starting verify...\n")
			s8 := time.Now()
			passed3 := normalSchnorrVerify(sch_vk, sig, m)
			e8 := time.Since(s8)

			if passed3 {
				fmt.Printf("verify Done! ---> \033[32mPASSED\033[0m\n\n")
			} else {
				fmt.Printf("verify Done! ---> \033[31mFAILED\033[0m\n\n")
			}

			fmt.Printf("Starting fExt...\n")
			s9 := time.Now()
			std := fExt(eg_pk, pre_sig, sig, eg_cts)
			e9 := time.Since(s9)

			fmt.Printf("extracted value: %v\n", std)

			correct := GetWeightedSTD(vals, weights)
			fmt.Printf("  correct value: %v\n", correct)

			if correct.Cmp(&std) == 0 {
				fmt.Printf("fExt Done! ---> \033[32mPASSED\033[0m\n\n")
			} else {
				fmt.Printf("fExt Done! ---> \033[31mFAILED\033[0m\n\n")
			}

			fmt.Printf("Run Time for database (%v entries, %v max size):\n", data_size, wit_size)
			// fmt.Printf("%vbgn kgen: %.9f\033[0m\n", getColor(e1), e1.Seconds())
			// fmt.Printf("%v   adgen: %.9f\033[0m\n", getColor(e2), e2.Seconds())
			// fmt.Printf("%v fpSign1: %.9f\033[0m\n", getColor(e3), e3.Seconds())
			// fmt.Printf("%v fpVrfy1: %.9f\033[0m\n", getColor(e4), e4.Seconds())
			// fmt.Printf("%v fpSign2: %.9f\033[0m\n", getColor(e5), e5.Seconds())
			// fmt.Printf("%v fpVrfy2: %.9f\033[0m\n", getColor(e6), e6.Seconds())
			// fmt.Printf("%v   adapt: %.9f\033[0m\n", getColor(e7), e7.Seconds())
			// fmt.Printf("%v    vrfy: %.9f\033[0m\n", getColor(e8), e8.Seconds())
			// fmt.Printf("%v    fext: %.9f\033[0m\n", getColor(e9), e9.Seconds())
			// fmt.Printf("---------------------\n")
			// tl := e1 + e2 + e3 + e4 + e5 + e6 + e7 + e8 + e9
			// fmt.Printf("%v   total: %.9f\033[0m\n", getColor(tl), tl.Seconds())
			// fmt.Printf("%v\n\n\n", strings.Repeat("-", 100))
			tl := e1 + e2 + e3 + e4 + e5 + e6 + e7 + e8 + e9
			// fmt.Printf("%v   total: %.9f\033[0m\n", getColor(tl), tl.Seconds())
			// fmt.Printf("%v\n\n\n", strings.Repeat("-", 100))
			fmt.Printf("bgn_kgen \tadgen \t\tfpSign1 \tfpVrfy1 \tfpSign2 \tfpVrfy2 \tadapt \t\tvrfy \t\tfext \t\ttotal")
			fmt.Println()
			fmt.Printf("%v%.9f\033[0m\t", getColor(e1), e1.Seconds())
			fmt.Printf("%v%.9f\033[0m\t", getColor(e2), e2.Seconds())
			fmt.Printf("%v%.9f\033[0m\t", getColor(e3), e3.Seconds())
			fmt.Printf("%v%.9f\033[0m\t", getColor(e4), e4.Seconds())
			fmt.Printf("%v%.9f\033[0m\t", getColor(e5), e5.Seconds())
			fmt.Printf("%v%.9f\033[0m\t", getColor(e6), e6.Seconds())
			fmt.Printf("%v%.9f\033[0m\t", getColor(e7), e7.Seconds())
			fmt.Printf("%v%.9f\033[0m\t", getColor(e8), e8.Seconds())
			fmt.Printf("%v%.9f\033[0m\t", getColor(e9), e9.Seconds())
			fmt.Printf("%v%.9f\033[0m\t", getColor(tl), tl.Seconds())
			fmt.Println()
		}
	}
}

func generate_sparse(size, num_zeros, max int64) []big.Int {
	res := make([]big.Int, size)
	zero := new(big.Int).SetInt64(0)
	max_val := new(big.Int).SetInt64(max)

	for i := 0; int64(i) < size; i++ {
		if int64(i) < num_zeros {
			res[i] = *zero
		} else {
			next := *newCryptoRandom(max_val)
			if next.Cmp(zero) == 0 {
				next.Add(&next, new(big.Int).SetInt64(1))
			}
			res[i] = next
		}
	}

	rand.Shuffle(len(res), func(i, j int) {
		res[i], res[j] = res[j], res[i]
	})

	return res
}

func TestFAS_SOFM(t *testing.T) {
	if run_sofm {
		// data_size_values := []int{10000}
		// data_size_values := []int{20000}
		// data_size_values := []int{30000}
		// data_size_values := []int{40000}
		// data_size_values := []int{50000}
		// data_size_values := []int{60000}
		// data_size_values := []int{70000}
		// data_size_values := []int{80000}
		data_size_values := []int{90000}
		// data_size_values := []int{100000}
		// data_size_values := []int{150000}
		// data_size_values := []int{200000}
		// data_size_values := []int{250000}
		for _, data_size := range data_size_values {
			// wit_size := 10
			wit_size := 1000
			latent_size := 8
			num_zeroes := int64(data_size) - int64(float32(data_size)*float32(0.001))
			bx := int64(180)
			bc := int64(64)
			bf := int64(8)

			fmt.Printf("%v\nRunning FAS on database (%v entries, %v max size ) \n\n", strings.Repeat("-", 100), data_size, wit_size)
			fmt.Printf("Function of choice: second order factorization machines of dataset\n\n")

			fmt.Printf("bx: %v\n", bx)
			fmt.Printf("bc: %v\n", bc)
			fmt.Printf("bf: %v\n", bf)

			s1 := time.Now()
			bgn_pk, bgn_sk, _ := bgn.NewKeyGen(KEYBITS, big.NewInt(MSGSPACE), POLYBASE, FPSCALEBASE, FPPREC, DET)
			e1 := time.Since(s1)

			bgn_pk.SetupDecryption(bgn_sk)

			fmt.Printf("\nGenerating %v data points ...\n", data_size)

			w0, latents := dummy_gen_sofm(int64(data_size), int64(latent_size), int64(wit_size))

			//fmt.Printf("Generated! ---> [%v, %v, ..., %v, %v]\n\n", vals[0], vals[1], vals[2], vals[3])

			weights := generate_1_weights(int64(data_size))

			fmt.Printf("Starting AdGen...\n")
			s2 := time.Now()
			w0_ct, w0_r, weight_cts, weight_rvals, latent_cts, latent_rvals := dummy_adgen_sofm(bgn_pk, w0, weights, latents)
			e2 := time.Since(s2)
			fmt.Printf("AdGen Done!\n\n")

			//fmt.Printf("Generated! ---> [%v, %v, ..., %v, %v]\n\n", bgn_cts[0], bgn_cts[1], bgn_cts[2], bgn_cts[3])
			//fmt.Printf("Generated! ---> [%v, %v, ..., %v, %v]\n\n", bgn_rs[0], bgn_rs[1], bgn_rs[2], bgn_rs[3])

			x_vals := generate_sparse(int64(data_size), num_zeroes, int64(2))
			//for i := range x_vals {
			//	x_vals[i] = *newCryptoRandom(new(big.Int).SetInt64(int64(wit_size)))
			//}

			fmt.Printf("Starting fpSign1...\n")
			s3 := time.Now()
			eg_sk, eg_pk, eg_cts, eg_pfs, pfs := fpSign1_sofm(bgn_pk, w0, w0_r, x_vals, weights, weight_rvals, latents, latent_rvals, bx, bc, bf)
			e3 := time.Since(s3)
			fmt.Printf("fpSign1 Done!\n\n")

			fmt.Printf("Starting fpVerify1...\n")
			s4 := time.Now()
			passed1 := fpVerify1_sofm(bgn_pk, x_vals, w0_ct, weight_cts, latent_cts, eg_sk, eg_pk, eg_cts, eg_pfs, pfs)
			e4 := time.Since(s4)

			if passed1 {
				fmt.Printf("fpVerify1 Done! ---> \033[32mPASSED\033[0m\n\n")
			} else {
				fmt.Printf("fpVerify1 Done! ---> \033[31mFAILED\033[0m\n\n")
			}

			sch_sk, sch_vk := normalSchnorrKeyGen(33)

			m, _ := hex.DecodeString("c301ba9de5d6053caad9f5eb46523f007702add2c62fa39de03146a36b8026b7")

			fmt.Printf("Starting fpSign2...\n")
			s5 := time.Now()
			pre_sig := fpSign2(sch_sk, sch_vk, m, eg_pk)
			e5 := time.Since(s5)
			fmt.Printf("fpSign2 Done!\n\n")

			fmt.Printf("Starting fpVerify2...\n")
			s6 := time.Now()
			passed2 := fpVerify2(sch_vk, m, eg_pk, pre_sig)
			e6 := time.Since(s6)

			if passed2 {
				fmt.Printf("fpVerify2 Done! ---> \033[32mPASSED\033[0m\n\n")
			} else {
				fmt.Printf("fpVerify2 Done! ---> \033[31mFAILED\033[0m\n\n")
			}

			fmt.Printf("Starting adapt...\n")
			s7 := time.Now()
			sig := adapt(sch_vk, m, eg_sk, pre_sig)
			e7 := time.Since(s7)
			fmt.Printf("adapt Done!\n\n")

			fmt.Printf("Starting verify...\n")
			s8 := time.Now()
			passed3 := normalSchnorrVerify(sch_vk, sig, m)
			e8 := time.Since(s8)

			if passed3 {
				fmt.Printf("verify Done! ---> \033[32mPASSED\033[0m\n\n")
			} else {
				fmt.Printf("verify Done! ---> \033[31mFAILED\033[0m\n\n")
			}

			fmt.Printf("Starting fExt...\n")
			s9 := time.Now()
			sofm := fExt(eg_pk, pre_sig, sig, eg_cts)
			e9 := time.Since(s9)

			fmt.Printf("extracted value: %v\n", sofm)

			correct := GetSOFM(w0, x_vals, weights, latents)
			fmt.Printf("  correct value: %v\n", correct)

			if correct.Cmp(&sofm) == 0 {
				fmt.Printf("fExt Done! ---> \033[32mPASSED\033[0m\n\n")
			} else {
				fmt.Printf("fExt Done! ---> \033[31mFAILED\033[0m\n\n")
			}

			fmt.Printf("Run Time for database (%v entries, %v max size):\n", data_size, wit_size)
			tl := e1 + e2 + e3 + e4 + e5 + e6 + e7 + e8 + e9

			fmt.Printf("bgn_kgen \tadgen \t\tfpSign1 \tfpVrfy1 \tfpSign2 \tfpVrfy2 \tadapt \t\tvrfy \t\tfext \t\ttotal")
			fmt.Println()
			fmt.Printf("%v%.9f\033[0m\t", getColor(e1), e1.Seconds())
			fmt.Printf("%v%.9f\033[0m\t", getColor(e2), e2.Seconds())
			fmt.Printf("%v%.9f\033[0m\t", getColor(e3), e3.Seconds())
			fmt.Printf("%v%.9f\033[0m\t", getColor(e4), e4.Seconds())
			fmt.Printf("%v%.9f\033[0m\t", getColor(e5), e5.Seconds())
			fmt.Printf("%v%.9f\033[0m\t", getColor(e6), e6.Seconds())
			fmt.Printf("%v%.9f\033[0m\t", getColor(e7), e7.Seconds())
			fmt.Printf("%v%.9f\033[0m\t", getColor(e8), e8.Seconds())
			fmt.Printf("%v%.9f\033[0m\t", getColor(e9), e9.Seconds())
			fmt.Printf("%v%.9f\033[0m\t", getColor(tl), tl.Seconds())
			fmt.Println()
		}
	}
}

func TestBitElGamalProof(t *testing.T) {

	if run_bitpf {

		fmt.Printf("%v\nTesting Proof of ElGamal Correctness for Bit encryptions\n\n", strings.Repeat("-", 100))

		eg_sk, eg_pk := ElGamalKeyGen(23234)

		bit := uint32(0)

		bitVal := new(secp256k1.ModNScalar).SetInt(bit)

		beta := createModNScalar(newCryptoRandom(secp256k1.Params().P))

		fmt.Printf("Encypting bit %v with ElGamal.\n\n", bit)

		ct := ElGamalEncryptionWithRandomness(eg_sk, eg_pk, bitVal, beta)

		pf := proveElGamalBitCorrectness(eg_pk, ct.ct1, ct.ct2, bit, beta, 100)

		valid := verifyProofBitElGamal(pf)

		fmt.Printf("\nbit elgamal proof verification: %v\n", valid)

		fmt.Printf("%v\n\n\n", strings.Repeat("-", 100))
	}
}
