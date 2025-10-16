package bgn_fas

import (
	"encoding/hex"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func TestSchnorrSignature(t *testing.T) {
	tests := []struct {
		name string // test description
	}{{
		name: "testing",
	}}

	for _, test := range tests {
		t.Log(test.name)

		var SK *secp256k1.ModNScalar
		var VK *secp256k1.JacobianPoint

		// sample key pair
		SK, VK = normalSchnorrKeyGen(0)

		// test message
		m, _ := hex.DecodeString("c301ba9de5d6053caad9f5eb46523f007702add2c62fa39de03146a36b8026b7")

		// generate Schnorr Signature for message m using key pair
		sig, _ := normalSchnorrSign(SK, VK, m)

		// run verification on the signature
		out := normalSchnorrVerify(VK, sig, m)

		if out {
			t.Log("Verification Passed!")
		} else {
			t.Log("Failed Verification.")
		}
	}
}

func TestSchnorrAdaptorSignature(t *testing.T) {
	tests := []struct {
		name string // test description
	}{{
		name: "testing",
	}}

	for _, test := range tests {
		t.Log(test.name)

		// sample key pair
		var SK *secp256k1.ModNScalar
		var VK *secp256k1.JacobianPoint
		SK, VK = normalSchnorrKeyGen(0)

		// sample (statment,witness) pair
		var y *secp256k1.ModNScalar
		var Y *secp256k1.JacobianPoint

		y, Y = normalRelGen(200)

		// test message
		m, _ := hex.DecodeString("c301ba9de5d6053caad9f5eb46523f007702add2c62fa39de03146a36b8026b7")

		// generate a pre signature for m w.r.t Y using the key pair
		preSig, _ := normalSchnorrPreSign(SK, VK, Y, m)

		// run pre verification on the pre signature
		out := normalSchnorrPreVerify(VK, preSig, Y, m)

		if out {
			t.Log("Pre-Verification Passed!")
		} else {
			t.Log("Failed Pre-Verification.")
		}

		adaptedSig, _ := normalSchnorrAdapt(preSig, y)

		out2 := normalSchnorrVerify(VK, adaptedSig, m)

		if out2 {
			t.Log("Verification Passed for adapted signature!")
		} else {
			t.Log("Failed Verification for adapted signature.")
		}

		wit := normalSchnorrExtract(preSig, adaptedSig)

		if wit.Equals(y) {
			t.Log("Extraction Successful!")
		} else {
			t.Log("Failed Extraction.")
		}

	}
}
