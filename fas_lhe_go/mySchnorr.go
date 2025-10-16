package fas_lhe_go

import (
	"errors"
	"math/rand"
	"time"

	"github.com/decred/dcrd/crypto/blake256"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

const (
	// SignatureSize is the size of an encoded Schnorr signature.
	SignatureSize = 64

	// scalarSize is the size of an encoded big endian scalar.
	scalarSize = 32
)

type SchnorrSignature struct {
	c secp256k1.ModNScalar
	s secp256k1.ModNScalar
}

func NewSchnorrSignature(c *secp256k1.ModNScalar, s *secp256k1.ModNScalar) *SchnorrSignature {
	var sig SchnorrSignature
	sig.c.Set(c)
	sig.s.Set(s)
	return &sig
}

// myRandModNScalar returns a mod N scalar created from a random value generated
// by the passed rng.
func myRandModNScalar(rng *rand.Rand) (*secp256k1.ModNScalar, error) {

	var buf [32]byte
	var modNVal secp256k1.ModNScalar

	if _, err := rng.Read(buf[:]); err != nil {
		return &modNVal, errors.New("empty name")
	}

	// Create and return a mod N scalar.
	modNVal.SetBytes(&buf)
	return &modNVal, nil
}

func normalRelGen(randVal int64) (*secp256k1.ModNScalar, *secp256k1.JacobianPoint) {
	// create the RNG used for getting random value y
	seed := time.Now().Unix() + randVal
	rng := rand.New(rand.NewSource(seed))

	var Y secp256k1.JacobianPoint
	y, _ := myRandModNScalar(rng)
	secp256k1.ScalarBaseMultNonConst(y, &Y)

	return y, &Y
}

func normalSchnorrKeyGen(randVal int64) (*secp256k1.ModNScalar, *secp256k1.JacobianPoint) {
	// create the RNG used for getting random value r
	seed := time.Now().Unix() + randVal
	rng := rand.New(rand.NewSource(seed))

	var VK secp256k1.JacobianPoint
	// sample randomness SK, set VK = g^(-sk)
	SK, _ := myRandModNScalar(rng)
	secp256k1.ScalarBaseMultNonConst(new(secp256k1.ModNScalar).NegateVal(SK), &VK)

	// return the signing/verification key pair
	return SK, &VK
}

func normalSchnorrSign(SK *secp256k1.ModNScalar, VK *secp256k1.JacobianPoint, m []byte) (*SchnorrSignature, error) {
	// create the RNG used for getting random value r
	seed := time.Now().Unix()
	rng := rand.New(rand.NewSource(seed))

	var R secp256k1.JacobianPoint
	// sample randomness r, set R = g^r
	r, _ := myRandModNScalar(rng)
	secp256k1.ScalarBaseMultNonConst(r, &R)
	R.ToAffine()

	// do hash H(VK || R || m)
	var commitmentInput [scalarSize * 5]byte
	(&VK.X).PutBytesUnchecked(commitmentInput[0:scalarSize])
	(&VK.Y).PutBytesUnchecked(commitmentInput[scalarSize : scalarSize*2])
	(&R.X).PutBytesUnchecked(commitmentInput[scalarSize*2 : scalarSize*3])
	(&R.Y).PutBytesUnchecked(commitmentInput[scalarSize*3 : scalarSize*4])
	copy(commitmentInput[scalarSize*4:], m)
	commitment := blake256.Sum256(commitmentInput[:])

	// now we have that c = H(VK || R || m)
	var c secp256k1.ModNScalar
	c.SetBytes(&commitment)

	// calcuate s = (c * sk) + r
	s := new(secp256k1.ModNScalar).Mul2(&c, SK).Add(r)
	r.Zero()

	// return a new signature of (c,s)
	return NewSchnorrSignature(&c, s), nil
}

func normalSchnorrVerify(VK *secp256k1.JacobianPoint, sig *SchnorrSignature, m []byte) bool {

	var cVK, R, sG secp256k1.JacobianPoint
	// compute R = g^s + vk^c
	secp256k1.ScalarMultNonConst(&sig.c, VK, &cVK)
	secp256k1.ScalarBaseMultNonConst(&sig.s, &sG)
	secp256k1.AddNonConst(&sG, &cVK, &R)
	R.ToAffine()

	// do hash H(VK || R || m)
	var commitmentInput [scalarSize * 5]byte
	(&VK.X).PutBytesUnchecked(commitmentInput[0:scalarSize])
	(&VK.Y).PutBytesUnchecked(commitmentInput[scalarSize : scalarSize*2])
	(&R.X).PutBytesUnchecked(commitmentInput[scalarSize*2 : scalarSize*3])
	(&R.Y).PutBytesUnchecked(commitmentInput[scalarSize*3 : scalarSize*4])
	copy(commitmentInput[scalarSize*4:], m)
	commitment := blake256.Sum256(commitmentInput[:])

	// now we have that c = H(VK || R || m)
	var c secp256k1.ModNScalar
	c.SetBytes(&commitment)

	// Verify that sig.c == c
	return (&c).Equals(&sig.c)
}

func normalSchnorrPreSign(SK *secp256k1.ModNScalar, VK *secp256k1.JacobianPoint, Y *secp256k1.JacobianPoint, m []byte) (*SchnorrSignature, error) {
	// create the RNG used for getting random value r
	seed := time.Now().Unix()
	rng := rand.New(rand.NewSource(seed))

	var R, RY secp256k1.JacobianPoint
	// sample randomness r, set R = g^r
	r, _ := myRandModNScalar(rng)
	secp256k1.ScalarBaseMultNonConst(r, &R)
	secp256k1.AddNonConst(&R, Y, &RY)
	RY.ToAffine()

	// do hash H(VK || R || m)
	var commitmentInput [scalarSize * 5]byte
	(&VK.X).PutBytesUnchecked(commitmentInput[0:scalarSize])
	(&VK.Y).PutBytesUnchecked(commitmentInput[scalarSize : scalarSize*2])
	(&RY.X).PutBytesUnchecked(commitmentInput[scalarSize*2 : scalarSize*3])
	(&RY.Y).PutBytesUnchecked(commitmentInput[scalarSize*3 : scalarSize*4])
	copy(commitmentInput[scalarSize*4:], m)
	commitment := blake256.Sum256(commitmentInput[:])

	// now we have that c = H(VK || R || m)
	var c secp256k1.ModNScalar
	c.SetBytes(&commitment)

	// calcuate s = (c * sk) + r
	s := new(secp256k1.ModNScalar).Mul2(&c, SK).Add(r)
	r.Zero()

	// return a new signature of (c,s)
	return NewSchnorrSignature(&c, s), nil
}

func normalSchnorrPreVerify(VK *secp256k1.JacobianPoint, preSig *SchnorrSignature, Y *secp256k1.JacobianPoint, m []byte) bool {

	var cVK, R, sG, RY secp256k1.JacobianPoint
	// compute R = g^s + vk^c
	secp256k1.ScalarMultNonConst(&preSig.c, VK, &cVK)
	secp256k1.ScalarBaseMultNonConst(&preSig.s, &sG)
	secp256k1.AddNonConst(&sG, &cVK, &R)
	secp256k1.AddNonConst(&R, Y, &RY)
	RY.ToAffine()

	// do hash H(VK || R || m)
	var commitmentInput [scalarSize * 5]byte
	(&VK.X).PutBytesUnchecked(commitmentInput[0:scalarSize])
	(&VK.Y).PutBytesUnchecked(commitmentInput[scalarSize : scalarSize*2])
	(&RY.X).PutBytesUnchecked(commitmentInput[scalarSize*2 : scalarSize*3])
	(&RY.Y).PutBytesUnchecked(commitmentInput[scalarSize*3 : scalarSize*4])
	copy(commitmentInput[scalarSize*4:], m)
	commitment := blake256.Sum256(commitmentInput[:])

	// now we have that c = H(VK || R || m)
	var c secp256k1.ModNScalar
	c.SetBytes(&commitment)

	// Verify that sig.c == c
	return (&c).Equals(&preSig.c)
}

func normalSchnorrAdapt(preSig *SchnorrSignature, y *secp256k1.ModNScalar) (*SchnorrSignature, error) {
	// Parse the pre signature as (c, s)
	var c, s secp256k1.ModNScalar
	c.Set(&preSig.c)
	s.Set(&preSig.s)

	// set s = s + y
	s.Add(y)

	// return the adapted signature
	return NewSchnorrSignature(&c, &s), nil
}

func normalSchnorrExtract(preSig *SchnorrSignature, sig *SchnorrSignature) *secp256k1.ModNScalar {
	var sPre, s, y secp256k1.ModNScalar
	sPre.Set(&preSig.s)
	s.Set(&sig.s)

	// set y = s-(~s)
	y.NegateVal(&sPre).Add(&s)

	return &y
}
