package fas_lhe_go

import (
	"fmt"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

type pope_stmt struct {
	mpk    *secp256k1.JacobianPoint
	pk     *secp256k1.JacobianPoint
	ct_hat *ElGamalCiphertext
	ct_tde *ElGamalCiphertext
}

type pope_wit struct {
	msk   *secp256k1.ModNScalar
	sk    *secp256k1.ModNScalar
	r_hat *secp256k1.ModNScalar
	r_tde *secp256k1.ModNScalar
	f_wit *secp256k1.ModNScalar
}

type pope_proof struct {
	a1 *secp256k1.JacobianPoint
	a2 *secp256k1.JacobianPoint
	a3 *secp256k1.JacobianPoint
	a4 *secp256k1.JacobianPoint
	a5 *secp256k1.JacobianPoint
	a6 *secp256k1.JacobianPoint
	a7 *secp256k1.JacobianPoint
	c  *secp256k1.ModNScalar
	z1 *secp256k1.ModNScalar
	z2 *secp256k1.ModNScalar
	z3 *secp256k1.ModNScalar
	z4 *secp256k1.ModNScalar
	z5 *secp256k1.ModNScalar
}

// creat the LHE NIZK proof
func pope_prove(stmt pope_stmt, wit pope_wit) *pope_proof {
	var a1 secp256k1.JacobianPoint
	var a2 secp256k1.JacobianPoint
	var a3 secp256k1.JacobianPoint
	var a4 secp256k1.JacobianPoint
	var a5 secp256k1.JacobianPoint
	var a6 secp256k1.JacobianPoint
	var a7 secp256k1.JacobianPoint

	k1 := createModNScalar(newCryptoRandom(secp256k1.Params().P))
	k2 := createModNScalar(newCryptoRandom(secp256k1.Params().P))
	k3 := createModNScalar(newCryptoRandom(secp256k1.Params().P))
	k4 := createModNScalar(newCryptoRandom(secp256k1.Params().P))
	k5 := createModNScalar(newCryptoRandom(secp256k1.Params().P))

	secp256k1.ScalarBaseMultNonConst(k1, &a1)
	secp256k1.ScalarBaseMultNonConst(k2, &a2)
	secp256k1.ScalarBaseMultNonConst(k3, &a3)
	secp256k1.ScalarBaseMultNonConst(k4, &a4)
	secp256k1.ScalarBaseMultNonConst(k5, &a5)

	secp256k1.ScalarMultNonConst(k1, stmt.ct_hat.ct1, &a6)
	secp256k1.ScalarMultNonConst(k2, stmt.ct_tde.ct1, &a7)

	c := createModNScalar(newCryptoRandom(secp256k1.Params().P))

	var z1 secp256k1.ModNScalar
	var z2 secp256k1.ModNScalar
	var z3 secp256k1.ModNScalar
	var z4 secp256k1.ModNScalar
	var z5 secp256k1.ModNScalar

	z1.Mul2(c, wit.msk).Add(k1)
	z2.Mul2(c, wit.sk).Add(k2)
	z3.Mul2(c, wit.r_hat).Add(k3)
	z4.Mul2(c, wit.r_tde).Add(k4)
	z5.Mul2(c, wit.f_wit).Add(k5)

	return &pope_proof{&a1, &a2, &a3, &a4, &a5, &a6, &a7, c, &z1, &z2, &z3, &z4, &z5}
}

func pope_verify(stmt pope_stmt, pf pope_proof) bool {
	var lhs1 secp256k1.JacobianPoint
	var lhs2 secp256k1.JacobianPoint
	var lhs3 secp256k1.JacobianPoint
	var lhs4 secp256k1.JacobianPoint
	var lhs5 secp256k1.JacobianPoint
	var lhs6 secp256k1.JacobianPoint

	// g^z_1
	secp256k1.ScalarBaseMultNonConst(pf.z1, &lhs1)

	// g^z_2
	secp256k1.ScalarBaseMultNonConst(pf.z2, &lhs2)

	// g^z_3
	secp256k1.ScalarBaseMultNonConst(pf.z3, &lhs3)

	// g^z_4
	secp256k1.ScalarBaseMultNonConst(pf.z4, &lhs4)

	// g^z_5
	var ct_hat_z1 secp256k1.JacobianPoint
	secp256k1.ScalarMultNonConst(pf.z1, stmt.ct_hat.ct1, &ct_hat_z1)
	secp256k1.ScalarBaseMultNonConst(pf.z5, &lhs5)
	secp256k1.AddNonConst(&lhs5, &ct_hat_z1, &lhs5)

	// g^z_6
	var ct_tde_z2 secp256k1.JacobianPoint
	secp256k1.ScalarMultNonConst(pf.z2, stmt.ct_tde.ct1, &ct_tde_z2)
	secp256k1.ScalarBaseMultNonConst(pf.z5, &lhs6)
	secp256k1.AddNonConst(&lhs6, &ct_tde_z2, &lhs6)

	var rhs1 secp256k1.JacobianPoint
	var rhs2 secp256k1.JacobianPoint
	var rhs3 secp256k1.JacobianPoint
	var rhs4 secp256k1.JacobianPoint
	var rhs5 secp256k1.JacobianPoint
	var rhs6 secp256k1.JacobianPoint

	secp256k1.ScalarMultNonConst(pf.c, stmt.mpk, &rhs1)
	secp256k1.AddNonConst(&rhs1, pf.a1, &rhs1)

	secp256k1.ScalarMultNonConst(pf.c, stmt.pk, &rhs2)
	secp256k1.AddNonConst(&rhs2, pf.a2, &rhs2)

	secp256k1.ScalarMultNonConst(pf.c, stmt.ct_hat.ct1, &rhs3)
	secp256k1.AddNonConst(&rhs3, pf.a3, &rhs3)

	secp256k1.ScalarMultNonConst(pf.c, stmt.ct_tde.ct1, &rhs4)
	secp256k1.AddNonConst(&rhs4, pf.a4, &rhs4)

	secp256k1.ScalarMultNonConst(pf.c, stmt.ct_hat.ct2, &rhs5)
	secp256k1.AddNonConst(&rhs5, pf.a5, &rhs5)
	secp256k1.AddNonConst(&rhs5, pf.a6, &rhs5)

	secp256k1.ScalarMultNonConst(pf.c, stmt.ct_tde.ct2, &rhs6)
	secp256k1.AddNonConst(&rhs6, pf.a5, &rhs6)
	secp256k1.AddNonConst(&rhs6, pf.a7, &rhs6)

	chk_1 := EquivalentNonConst(&lhs1, &rhs1)
	chk_2 := EquivalentNonConst(&lhs2, &rhs2)
	chk_3 := EquivalentNonConst(&lhs3, &rhs3)
	chk_4 := EquivalentNonConst(&lhs4, &rhs4)
	chk_5 := EquivalentNonConst(&lhs5, &rhs5)
	chk_6 := EquivalentNonConst(&lhs6, &rhs6)

	arr := []bool{chk_1, chk_2, chk_3, chk_4, chk_5, chk_6}

	for i, b := range arr {
		if b {
			// fmt.Printf("Check %d ---> \033[32mPASSED\033[0m\n", i+1)
		} else {
			fmt.Printf("Check %d ---> \033[31mFAILED\033[0m\n", i+1)
		}
	}

	return chk_1 && chk_2 && chk_3 && chk_4 && chk_5 && chk_6
}

// type for El Gamal bit proofs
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

// prove ElGamal Bit
func proveElGamalBitCorrectness(u, v, e *secp256k1.JacobianPoint, bit uint32, beta *secp256k1.ModNScalar) *ElGamalBitProof {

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

	// ROUND 1: generate v_t0, w_t0, v_t1, w_t1

	// sample for the proof for real ciphertext encrypting bit b
	beta_tb := createModNScalar(newCryptoRandom(secp256k1.Params().P))

	v_tb := makeZeroJacobian()
	secp256k1.ScalarBaseMultNonConst(beta_tb, v_tb)

	w_tb := makeZeroJacobian()
	secp256k1.ScalarMultNonConst(beta_tb, u, w_tb)

	// simulate the transcript for 1-b ciphertext
	cd := createModNScalar(newCryptoRandom(secp256k1.Params().P))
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

	c := createModNScalar(newCryptoRandom(secp256k1.Params().P))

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

func xorBytes(o1, o2 [32]byte) *[32]byte {
	xor := new([32]byte)
	for i := range o1 {
		xor[i] = o1[i] ^ o2[i]
	}
	return xor
}

// verify ElGamal bit proof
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
