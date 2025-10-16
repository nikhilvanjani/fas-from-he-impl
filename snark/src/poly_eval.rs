use ark_crypto_primitives::crh::poseidon::constraints::{CRHGadget, CRHParametersVar};
use ark_crypto_primitives::crh::poseidon::{CRH};
use ark_crypto_primitives::crh::{CRHScheme, CRHSchemeGadget};
use ark_crypto_primitives::sponge::poseidon::PoseidonConfig;

use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::eq::EqGadget;

use ark_bls12_377::{Bls12_377, Fr};
use ark_groth16::{Groth16, ProvingKey, VerifyingKey, Proof};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef};
use ark_std::rand::{Rng, SeedableRng, rngs::StdRng, CryptoRng};
use ark_std::UniformRand;

use ark_snark::{CircuitSpecificSetupSNARK, SNARK};
use std::time::{Instant};

// use std::fs;
// use std::fs::File;
// use std::io::Write;

struct PolynomialEvalCircuit {
    // for the function part
    vars: Vec<Fr>,  // private input x, y, z,... : the variables that form the polynomial
    eval: Fr, // private input f(x): the polynomial evaluation
    constants: Vec<Fr>, // public values a, b, c, ... : the constants attached to terms of polynomials
    degree: usize, //degree we want to raise variables to

    // for the hash part
    params: PoseidonConfig::<Fr>, // private hash parameters
    hash: Fr, //public hash
}

impl ConstraintSynthesizer<Fr> for PolynomialEvalCircuit {
    fn generate_constraints(
        self,
        cs: ConstraintSystemRef<Fr>,
    ) -> Result<(), ark_relations::r1cs::SynthesisError> {

        // get the values from the circuit structure
        let vars = self.vars;
        let eval = self.eval;
        let constants = self.constants;
        let degree = self.degree;
        
        // add the variables as witness variables
        let mut cs_vars = Vec::<FpVar<Fr>>::new();
        for var in vars {
            cs_vars.push(FpVar::<Fr>::new_witness(cs.clone(), || Ok(var))?);
        }

        // add the evaluation value as a witness variable
        let eval_var = FpVar::<Fr>::new_witness(cs.clone(), || Ok(eval))?;

        // add the constants as public inputs
        let mut cs_constants = Vec::<FpVar<Fr>>::new();
        for c in constants {
            cs_constants.push(FpVar::<Fr>::new_input(cs.clone(), || Ok(c))?);
        }

        // now do the intermediate calculations to go from x -> x^2 -> x^3 -> ... -> x^n (do this for each var)
        let mut all_intermediates = Vec::<Vec<FpVar<Fr>>>::new();

        for i in 0..cs_vars.len() {
            let mut intermediates = Vec::<FpVar<Fr>>::new();

            // push the initial var value: x
            intermediates.push(cs_vars[i].clone());
            for i in 1..degree {
                // compute next power by multiplying x to the var in i-1 slot
                let next_pow = intermediates[i-1].clone() * &intermediates[0];
                intermediates.push(next_pow);
            }

            // push all these vars
            all_intermediates.push(intermediates);
        }

        // here we will create the terms that we want to sum in the polynomial evaluation
        let mut sum_intermediates = Vec::<FpVar<Fr>>::new();
        for i in 0..all_intermediates.len() {
            // term = a_i * (x_i)^degree (where x_i is the ith variable)
            let term = all_intermediates[i][degree-1].clone() * &cs_constants[i];
            sum_intermediates.push(term);
        }

        // sum up the terms to get the final computation
        let mut computed_eval = FpVar::<Fr>::Constant(Fr::from(0));
        for val in sum_intermediates {
            computed_eval += val;
        }

        // ensure the computed poly eval is equal to that of the private input
        let _ = computed_eval.enforce_equal(&eval_var)?;

        println!("Number of constraints (no hash): {}", cs.num_constraints());

        // now moving onto poseidon hash part
        let params = self.params;
        let hash = self.hash;

        // Now genearating constraints for hash = Poseidon(x)
        let params_poseidon = CRHParametersVar::<Fr>::new_witness(cs.clone(), || Ok(params)).unwrap();

        // read in the hash public input
        let hash_var = FpVar::<Fr>::new_input(cs.clone(), || Ok(hash))?;

        // get the output of the hash
        let crh_var = CRHGadget::<Fr>::evaluate(&params_poseidon, &cs_vars[..]).unwrap();

        // ensure the computed hash is equal to the public input hash
        let _ = crh_var.enforce_equal(&hash_var);

        println!("Number of total constraints: {}", cs.num_constraints());

        Ok(())
    }
}

fn generate_parameters_poly_eval<R: Rng + CryptoRng>(rng: &mut R, circuit: PolynomialEvalCircuit) -> (ProvingKey<Bls12_377>, VerifyingKey<Bls12_377>) {
    // Generate proving and verification keys for the given circuit
    let (pk, vk) = Groth16::<Bls12_377>::setup(circuit, rng).expect("Parameter generation failed");

    (pk, vk)
}

fn generate_proof_poly_eval(pk: &ProvingKey<Bls12_377>, circuit: PolynomialEvalCircuit, rng: &mut StdRng) -> Proof<Bls12_377> {
    // Generate the proof for the given circuit
    Groth16::<Bls12_377>::prove(pk, circuit, rng).expect("Proof generation failed")
}

fn verify_proof_poly_eval(vk: &VerifyingKey<Bls12_377>, proof: &Proof<Bls12_377>, constants: Vec::<Fr>, hash: Fr) -> bool {
    // Verify the given proof using the public inputs constants and hash
    let mut public_inputs = Vec::<Fr>::new();
    for i in 0..constants.len() {
        public_inputs.push(constants[i]);
    }
    public_inputs.push(hash);

    Groth16::<Bls12_377>::verify(vk, &public_inputs, proof).expect("Verification failed")
}

pub fn get_eval(vars: Vec<Fr>, constants: Vec<Fr>, degree: usize) -> Fr {
    // compute the polynomial evaluation for the given inputs

    let mut eval = Fr::from(0u64);

    for (var, constant) in vars.iter().zip(constants.iter()) {
        let mut cur = Fr::from(1u64);
        for _ in 0..degree{
            cur *= var;
        }

        eval += cur * constant;
    }

    eval
}

pub fn run_poly(numvar: i32, degree: i32, wbound: i32, fbound: i32) -> (f64, f64, f64, f64) {
    let rng = &mut StdRng::from_seed([50; 32]); // Random number generator with a fixed seed

    let mut vars = Vec::<Fr>::new();
    let mut constants = Vec::<Fr>::new();

    // generate random variables and witnesses
    for _ in 0..numvar {
        vars.push(Fr::from(rng.gen_range(0..=wbound)));
        constants.push(Fr::from(rng.gen_range(0..=fbound)));
    }

    // setup poseidon hash params
    let mut mds = vec![vec![]; 3];
    for i in 0..3 {
        for _ in 0..3 {
            mds[i].push(Fr::rand(rng));
        }
    }
    // more poseidon params
    let mut ark = vec![vec![]; 8 + 24];
    for i in 0..8 + 24 {
        for _ in 0..3 {
            ark[i].push(Fr::rand(rng));
        }
    }
    // now init params
    let params = PoseidonConfig::<Fr>::new(8, 24, 31, mds, ark, 2, 1);
    // perform the hash function
    let crh = CRH::<Fr>::evaluate(&params, vars.clone()).unwrap();

    // Step 1: Generate parameters
    let start_setup = Instant::now();
    let eval = get_eval(vars.clone(), constants.clone(), degree as usize);

    let circuit = PolynomialEvalCircuit {
        vars: vars.clone(),
        eval: eval.clone(),
        constants: constants.clone(),
        degree: degree as usize,

        params: params.clone(),
        hash: crh.clone(),
    };
    
    let (pk, vk) = generate_parameters_poly_eval(rng, circuit);
    let end_setup = start_setup.elapsed();


    // Step 2: Generate the proof
    let start_prove = Instant::now();

    let circuit = PolynomialEvalCircuit {
        vars: vars.clone(),
        eval: eval.clone(),
        constants: constants.clone(),
        degree: degree as usize,

        params: params.clone(),
        hash: crh.clone(),
    };

    println!("Generating proof...");

    let proof = generate_proof_poly_eval(&pk, circuit, rng);

    println!("Proof generated.");

    let end_prove = start_prove.elapsed();

    println!("Verifying proof...");

    // Step 3: Verify the proof
    let start_verify = Instant::now();
    let is_valid = verify_proof_poly_eval(&vk, &proof, constants.clone(), crh.clone());
    let end_verify = start_verify.elapsed();

    if is_valid {
        println!("Proof is valid! y = Eval(x, w) AND h = Poseidon(x) holds!\n");
    } else {
        println!("Proof is invalid.\n");
    }


    println!("---Poly Eval for {:?} Variables, {:?} Degree, {:?} Witness Bound, {:?} Function Bound---", numvar, degree, wbound, fbound);
    println!("Total\tSetup\tProver\tVerifier");
    println!("{:.3?}\t{:.3?}\t{:.3?}\t{:.3?}\n\n", (end_setup+end_prove+end_verify).as_secs_f64(), end_setup.as_secs_f64(), end_prove.as_secs_f64(), end_verify.as_secs_f64());

    // fs::create_dir_all("./output").unwrap();

    // println!("Directory created or already existed: ./output");

    // let mut file = File::create(format!("./output/poly_var{:?}_deg{:?}_wb{:?}_fb{:?}.txt", numvar, degree, wbound, fbound)).unwrap();

    // writeln!(file, "---Poly Eval for {:?} Variables, {:?} Degree, {:?} Witness Bound, {:?} Function Bound---", numvar, degree, wbound, fbound).unwrap();
    // writeln!(file, "Total\tSetup\tProver\tVerifier").unwrap();
    // writeln!(
    //     file,
    //     "{:.3}\t{:.3}\t{:.3}\t{:.3}\n",
    //     (end_setup + end_prove + end_verify).as_secs_f64(),
    //     end_setup.as_secs_f64(),
    //     end_prove.as_secs_f64(),
    //     end_verify.as_secs_f64()
    // ).unwrap();

    ((end_setup+end_prove+end_verify).as_secs_f64(), end_setup.as_secs_f64(), end_prove.as_secs_f64(), end_verify.as_secs_f64())
}

