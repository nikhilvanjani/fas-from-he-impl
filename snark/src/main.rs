// import linear circuit
mod linear;
use linear::run_sum;

// import quadratic circuit
mod quadratic;
use quadratic::run_wsd;

// import higher degree functions
mod poly_eval;
use poly_eval::run_poly;

// old poly_eval that just does 1 variable
mod poly_eval_initial;
use poly_eval_initial::run_poly_initial;

use std::fs;
use std::fs::File;
use std::io::Write;

fn main() {
    // // Enable memory tracking
    // malloc_count::reset();

    // let lengths = vec![1, 10, 100, 1000, 10000, 100000];
    // //let lengths = vec![1000000, 10000000];
    // for l in lengths {
    //     if WSD {
    //         run_wsd(l);
    //     } 
    //     if SUM {
    //         run_sum(l);
    //     }
    // }

    let args: Vec<String> = std::env::args().collect();
    let argument = &args[1];

    if argument == "sum" {
        println!("Testing SUM");
        let length = args[2].parse::<i32>().expect("Argument 1 (length) must be a valid integer");
        run_sum(length);
        println!();
    }
    if argument == "wsd" {
        println!("Testing WSD");
        let length = args[2].parse::<i32>().expect("Argument 1 (length) must be a valid integer");
        run_wsd(length);
        println!();
    }
    if argument == "poly_old" {
        println!("Testing POLY EVAL INITIAL");
        let degree = args[2].parse::<i32>().expect("Argument 1 (degree) must be a valid integer");
        let wbound = args[3].parse::<i32>().expect("Argument 2 (wbound) must be a valid integer");
        let fbound = args[4].parse::<i32>().expect("Argument 3 (fbound) must be a valid integer");
        run_poly_initial(degree, wbound, fbound);
        println!();
    }
    if argument == "poly" {
        println!("Testing POLY EVAL");

        // specify parameters we want to test with
        let numvars = vec![10, 100, 1000, 10000];
        let degrees = vec![3, 4, 5];
        let bounds = vec![10, 100];

        // create a directory for output files, if it doesn't exist already
        fs::create_dir_all("./output").unwrap();

        // make a csv file to write output data to
        let mut file = File::create("./output/poly.csv").unwrap();
 
        // write column headers to the file
        writeln!(file, "Variables,Degree,Witness Bound,Function Bound,Total Time,Setup Time,Prover Time,Verifier Time").unwrap();

        for numvar in numvars {
            for degree in degrees.clone() {
                for bound in bounds.clone() {
                    // run the poly eval for given parameters
                    let (total, setup, prove, verify) = run_poly(numvar, degree, bound, bound);

                    // write time data to the file in csv format
                    writeln!(
                        file,
                        "{:?},{:?},{:?},{:?},{:.3},{:.3},{:.3},{:.3}",
                        numvar, degree, bound, bound, total, setup, prove, verify
                    ).unwrap();
                }
            }
        }
    } 

}
