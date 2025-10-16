package fas_fe_go

import (
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func getColor(t float64) string {
	switch {
	case t < float64(1):
		return "\033[96m"
	case t < float64(5):
		return "\033[32m"
	case t < float64(10):
		return "\033[93m"
	case t < float64(100):
		return "\033[95m"
	default:
		return "\033[31m"
	}
}

func format_floats(times []float64) []string {
	strs := make([]string, len(times))

	for i, t := range times {
		strs[i] = fmt.Sprintf("%.9f", t)
	}

	return strs
}

func make_lens(power int) []int {
	lengths := make([]int, power+1)
	lengths[0] = 1
	for i := 1; i <= power; i++ {
		lengths[i] = lengths[i-1] * 10
	}
	return lengths
}

func TestFASFE(t *testing.T) {
	// faslens := make_lens(7)
	faslens := make([]int, 1)
	faslens[0] = 1000000
	// faslens = append(faslens, 30000000)
	max_weight := 100
	// max_weight := 1000
	// max_weight := 10000
	max_wit := 100
	// max_wit := 1000
	// max_wit := 10000
	dummy := true

	header := []string{"vector length", "witness bound", "function bound", "dlog bound", "total", "adgen", "auxgen", "auxverify", "fpSign", "fpVrfy", "adapt", "vrfy", "fext"}

	table := [][]string{header}

	for _, faslen := range faslens {
		dlog_bound := faslen * max_weight * max_wit

		cur_times := run_fas_fe(faslen, max_weight, max_wit, dummy, int64(dlog_bound))

		entry := []string{strconv.Itoa(faslen), strconv.Itoa(max_wit), strconv.Itoa(max_weight), strconv.Itoa(dlog_bound)}
		entry = append(entry, format_floats(cur_times)...)

		table = append(table, entry)
	}

	fmt.Printf("\nTable of Results:\n\n")
	for _, row := range table {
		fmt.Println(row)
		fmt.Println()
	}

	// SAVING THE DATA TO A CSV //

	fmt.Printf("\nSaving results to a csv...\n")

	// create a file name off current time (can keep track of runs)
	current := time.Now()

	// 01-02-2006 is just the string to indicate the MM/DD/YYYY format
	date := current.Format("01-02-2006")
	wgt_max := strconv.Itoa(max_weight)
	wit_max := strconv.Itoa(max_wit)

	file_name := fmt.Sprintf("fe_fas_%s_wit%s_wgt%s", date, wit_max, wgt_max)

	// create a csv file
	csv_file, _ := os.Create(fmt.Sprintf("%s.csv", file_name))
	writer := csv.NewWriter(csv_file)

	writer.WriteAll(table)

	csv_file.Close()

	fmt.Printf("\nData saved to: %s.csv\n\n", file_name)

}

func run_fas_fe(faslen, max_weight, max_wit int, dummy bool, bound int64) []float64 {
	fmt.Printf("%v\nRunning FAS FE on database (%v entries, %v wit max size, %v weights max size) \n\n", strings.Repeat("-", 100), faslen, max_wit, max_weight)
	// fmt.Printf("Function of choice: weighted sum\n\n")

	fmt.Printf("\nGenerating [%v wit] and [%v weights] ...\n", faslen, faslen)
	wit := make([]secp256k1.ModNScalar, faslen)
	weights := make([]secp256k1.ModNScalar, faslen)

	for i := 0; i < faslen; i++ {
		if !dummy {
			wit[i] = *createModNScalar(newCryptoRandom(big.NewInt(int64(max_wit))))
		}
		weights[i] = *createModNScalar(newCryptoRandom(big.NewInt(int64(max_weight))))
	}

	// if faslen == 1 {
	// 	fmt.Printf("Generated! ---> wit: [%v], weights: [%v] \n\n", wit[0].String(), weights[0].String())
	// } else {
	// 	fmt.Printf("Generated! ---> wit: [%v, %v, ..., %v, %v], weights: [%v, %v, ..., %v, %v] \n\n", wit[0].String(), wit[1].String(), wit[faslen-2].String(), wit[faslen-1].String(), weights[0].String(), weights[1].String(), weights[faslen-2].String(), weights[faslen-1].String())
	// }

	var advt advertisement
	var st seller_state

	// fmt.Printf("Starting AdGen...\n")
	s1 := time.Now()
	if !dummy {
		advt, st = adgen(wit)
	} else {
		advt, st, wit = dummy_adgen(faslen, max_wit)
	}
	e1 := time.Since(s1)
	// fmt.Printf("AdGen Done!\n\n")

	// fmt.Printf("Starting auxgen...\n")
	s2 := time.Now()
	aux := auxgen(advt, &st, weights)
	e2 := time.Since(s2)
	// fmt.Printf("auxgen Done!\n\n")

	// fmt.Printf("Starting auxverify...\n")
	s3 := time.Now()
	passed1 := auxverify(advt, weights, aux)
	e3 := time.Since(s3)

	if passed1 {
		// fmt.Printf("AuxVerify Done! ---> \033[32mPASSED\033[0m\n\n")
	} else {
		fmt.Printf("AuxVerify Done. ---> \033[31mFAILED\033[0m\n\n")
	}

	sch_sk, sch_vk := normalSchnorrKeyGen(33)

	m, _ := hex.DecodeString("c301ba9de5d6053caad9f5eb46523f007702add2c62fa39de03146a36b8026b7")

	// fmt.Printf("Starting fpSign...\n")
	s4 := time.Now()
	pre_sig := fpSign(sch_sk, sch_vk, m, aux.aux_f)
	e4 := time.Since(s4)
	// fmt.Printf("fpSign Done!\n\n")

	// fmt.Printf("Starting fpVerify...\n")
	s5 := time.Now()
	passed2 := fpVerify(sch_vk, m, aux.aux_f, pre_sig, advt, weights, aux)
	e5 := time.Since(s5)

	if passed2 {
		// fmt.Printf("fpVerify Done! ---> \033[32mPASSED\033[0m\n\n")
	} else {
		fmt.Printf("fpVerify Done! ---> \033[31mFAILED\033[0m\n\n")
	}

	// fmt.Printf("Starting adapt...\n")
	s6 := time.Now()
	sig := adapt(sch_vk, m, st, weights, pre_sig)
	e6 := time.Since(s6)
	// fmt.Printf("adapt Done!\n\n")

	// fmt.Printf("Starting verify...\n")
	s7 := time.Now()
	passed3 := normalSchnorrVerify(sch_vk, sig, m)
	e7 := time.Since(s7)

	if passed3 {
		// fmt.Printf("verify Done! ---> \033[32mPASSED\033[0m\n\n")
	} else {
		fmt.Printf("verify Done! ---> \033[31mFAILED\033[0m\n\n")
	}

	// fmt.Printf("Starting fExt...\n")
	s8 := time.Now()
	w_sum := fExt_fast(pre_sig, sig, advt, aux, weights, bound)
	e8 := time.Since(s8)
	// fmt.Printf("extracted value: %v\n", w_sum.String())

	correct := innerProductModN(wit, weights)
	// fmt.Printf("  correct value: %v\n", correct.String())

	if correct.Equals(w_sum) {
		// fmt.Printf("fExt Done! ---> \033[32mPASSED\033[0m\n\n")
	} else {
		fmt.Printf("fExt Done! ---> \033[31mFAILED\033[0m\n\n")
		fmt.Printf("extracted: %v\n", w_sum.String())
		fmt.Printf("correct: %v\n", correct.String())
	}

	tl := e1 + e2 + e3 + e4 + e5 + e6 + e7 + e8
	times := []float64{tl.Seconds(), e1.Seconds(), e2.Seconds(), e3.Seconds(), e4.Seconds(), e5.Seconds(), e6.Seconds(), e7.Seconds(), e8.Seconds()}

	fmt.Printf("Runtime for database (%v entries, %v wit max size, %v weights max size) \n\n", faslen, max_wit, max_weight)
	fmt.Printf("total \t\tadgen \t\tauxgen \t\tauxverify \tfpSign \t\tfpVrfy \t\tadapt \t\tvrfy \t\tfext\n")
	for _, t := range times {
		fmt.Printf("%v%.9f\033[0m\t", getColor(t), t)
	}
	fmt.Printf("\n%v\n", strings.Repeat("-", 100))

	return times
}
