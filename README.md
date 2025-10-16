This repository contains code for the following two papers:
-  Nikhil Vanjani, Pratik Soni, Sri Aravinda Krishnan Thyagarajan (2024). Functional Adaptor Signatures: Beyond All-or-Nothing Blockchain-based Payments. **In ACM CCS, 2024**. Paper link: https://eprint.iacr.org/2024/1523. 
-  Nikhil Vanjani, Garrett Greiner, Sri Aravinda Krishnan Thyagarajan, Pratik Soni (2025). New Constructions of Functional Adaptor Signatures: Broader Functions and Improved Efficiency. **In Submission**. Paper link: https://drive.google.com/drive/folders/1w_DcaVSGQQC-47inJmYHgHr2KhBZ4-yq?usp=sharing.

In more detail, 
- [VGTS25] presents Homomorphic Encryption (HE)-based FAS. Three instantiations are presented:
    - Using an FHE scheme for general functions allows to build FAS for general functions. In this work, we use the Torus FHE scheme and its implementation by Zama. Using it, we present two concrete applications: FAS for polynomial functions with implementation in `fas-from-fhe-polynomial.py` and FAS for training / fine-tuning ML models with implementation in `fas-from-fhe-ml-training.py`. Efficient implementation of the two FAS protocols in enabled by augmenting Zama's TFHE-rs library with a feature to track randomness of homomorphically evaluated ciphertexts. This augmented library is present in `fhe/zama_tfhe_rs` directory.
    - Using the Exponential El Gamal PKE as linear HE (LHE) allows to build FAS for linear functions. Python implementation can be found in `fas_from_lhe.py` and Go implementation can be found in `fas_lhe_go` directory.
    - Using the [BGN05] PKE as HE for degree-2 functions allows to build FAS for degree-2 functions. Go implementation can be found in `bgn_fas` directory.
- [VST24] presents Functional Encryption (FE)-based FAS scheme for linear functions. It's python implementation can be found in `fas.py` and Go implementation can be found in `fas_fe_go` directory. 


## Instructions for Compiling and running FHE-based FAS for polynomial functions.
1. First, we will create a virtual environment using conda, activate it and set up stuff. Note that we need python 3.11 for this project. 
    1. Create environment: 
        ```sh
        conda create -n fas_env python=3.11
        ```
    2. Activate environment: 
        ```sh
        conda activate fas_env
        ``` 
    3. Ensure python3.11 is correctly configured: 
        ```sh
        python --version
        ```
2. Clone the project and load submodules: 
    ```sh
    git clone git@github.com:nikhilvanjani/fas-impl-internal.git
    cd fas-impl-internal
    git submodule update --init --recursive
    ```
3. Install dependencies:
    ```sh
    pip install click
    pip install numpy
    pip install libnum
    pip install -U pip wheel setuptools
    pip install concrete-python
    ```
4. Set up tmp directory for storing files:
    ```sh
    mkdir fhe/interop2
    ```
    Export full path to ``interop2`` directory into ``TDIR``, for example as follows.
    ```sh
    export TDIR=/Users/nikhilvanjani/Desktop/cmu/phd/fas-impl-internal/fhe/interop2
    ```
    Export `DYLD_LIBRARY_PATH` appropriately.
    ```sh
    export DYLD_LIBRARY_PATH=/opt/homebrew/anaconda3/envs/fas_env/lib/python3.11/site-packages/torch/lib
    ```
    
5. Run FHE-based FAS program (excluding NIZK_eq's FHE related stuff). This also generates and stores the Concrete keys in $TDIR.
    ```sh
    python fas-from-fhe-polynomial.py
    ```
6. Using concrete keys, generate TFHE-rs keys. This is a one-time setup and is slow, taking ~10 minutes mainly for computing the key switching key (ksk). This is because ksk here is computed as a public-key encryption (instead of a secret-key encryption) which is slow. Public-key encryption is used because it allows to track the random mask used for computing ksk, which is crucial for later speeding up computing the NIZK_eq witness.
    ```sh
    cd fhe/randomness_tracking
    cargo run --release -- save_on_file_partial_keygen $TDIR/tfhers_client_key $TDIR/tfhers_server_key $TDIR/tfhers_sk $TDIR/tfhers_ksk_mask_vector $TDIR/tfhers_ksk_msg_vector $TDIR/tfhers_server_pk $TDIR/concrete_sk
    ```
    Then, Run NIZK_eq's FHE related stuff. 
    ```sh
    cargo run --release -- fhe_nizk $TDIR/tfhers_server_key $TDIR/tfhers_ksk_mask_vector $TDIR/tfhers_ksk_msg_vector $TDIR/tfhers_server_pk $TDIR/tfhers_ct_evaluated $TDIR/nizk_random_messages.csv $TDIR/nizk_random_set.csv
    ```
## Instructions for Compiling and running FHE-based FAS for fine-tuning ML model (eg, SGD classifier here).
1. Go to the `fas-impl-internal` directory.
2. Install dependencies:
    ```sh
    pip install matplotlib
    pip install scikit-learn
    pip install concrete-ml
    ```
3. Run FHE-based FAS program (excluding NIZK_eq's FHE related stuff).
    ```sh
    python fas-from-fhe-ml-training.py
    ```

