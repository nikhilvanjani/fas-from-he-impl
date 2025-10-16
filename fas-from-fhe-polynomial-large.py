############################################################
#### Description:
# Our implementation of Functional Adaptor Signatures from Fully Homomorphic Encryption. 

# Step by step flow for degree 3 and variables = 2.
# 1. len_range, wit_bound_range, f_bound_range are set.
# 2. for faslen in len_range, for wit_bound in wit_bound_range, for f_bound in f_bound_range:
#    1. inputset_degree_3_var_2 is generated.
#    2. witness and f are generated.
#    3. fas_adgen is called to generate the advertisement and seller state, where setting-specific inputs are 
#           1. polynomial_degree_3_var_2_tfhers,
#           2. parameter_encryption_statuses_degree_3_var_2,
#           3. inputset_degree_3_var_2.
#    fas_adgen computes the following:
#           1. circuit, tfhers_bridge are generated using ccompile.
#           2. concrete client keys are generated and saved on disk.
#           3. concrete sk is generated and saved on disk.
#           4. client and server are created from circuit.
#           5. evaluation keys are generated from client.
#           6. witness is encrypted using the concrete client to generate the rust ciphertexts for the witness.
#    4. fas_fpresign1_buyer is called to generate the aux_f_buyer.
#           1. encodings of function coefficients are created using client.encrypt.
#           2. Concrete evaluated ciphertext is generated using server.run.
#           3. export_helper is called to save the ciphertext on disk in TFHE (rust) format.
#           4. The Concrete evaluated ciphertext is returned.
#    5. fas_fpresign1 is called to generate the aux_f, nizk_proof, elgamal time, nizk prover time.
#           1. result is obtained by decrypting ct_fhe_eval using the concrete client.
#           2. result is decoded using tfhers_type.decode.
#           3. w is computed using polynomial_degree_3_var_2.
#           4. If decoded != w, ValueError is raised.
#           5. w_bits is computed.
#           6. ElGamal keys are generated using eg_setup.
#           7. w_bits are encrypted using eg_encrypt_with_random_coins_and_sk to generate ct0_w, ct1_w.
#           8. Homomorphic evaluation is performed on ct0_w, ct1_w to generate ct0_eg, ct1_eg using eg_heval.
#           9. r_eg is computed.
#           10. nizk_statement and nizk_witness are created.
#           11. nizk_prove is called to generate the nizk proof's El Gamal part.
#           12. NIZK prover's FHE part is handled externally in Rust via randomness_tracking.
#    6. fas_fpreverify1 is called to verify the nizk proof's El Gamal part.
#           1. Nizk verification's FHE part is handled externally in Rust via randomness_tracking.
#    7. fas_fpresign2 is called to generate the presig.
#    8. fas_fpreverify2 is called to verify the presig.
#    9. fas_adapt is called to generate the adapted signature.
#    10. schnorr_verify is called to verify the adapted signature.
#    11. fas_fext is called to extract the value.



# Step by step flow for degree 3 and variables = 10000.
# 1. len_range, wit_bound_range, f_bound_range are set.
# 2. for faslen in len_range, for wit_bound in wit_bound_range, for f_bound in f_bound_range:
#    1. inputset_degree_3_var_2 is generated. (TODO: simple)
#    2. witness and f are generated. (TODO: simple)
#    3. fas_adgen is called to generate the advertisement and seller state, where setting-specific inputs are 
#           1. polynomial_degree_3_var_2_tfhers, (TODO: simple)
#           2. parameter_encryption_statuses_degree_3_var_2, (TODO: simple)
#           3. inputset_degree_3_var_2. (TODO: simple)
#    fas_adgen computes the following:
#           1. circuit, tfhers_bridge are generated using ccompile. (TODO: complex)
#           2. concrete client keys are generated and saved on disk. (TODO: simple)
#           3. concrete sk is generated and saved on disk. (TODO: simple)
#           4. client and server are created from circuit. (TODO: simple)
#           5. evaluation keys are generated from client. (TODO: complex: we want to reuse evaluation keys across multiple simpler circuits because generating evaluation keys is expensive and its size is 11GB)
#           6. witness is encrypted using the concrete client to generate the rust ciphertexts for the witness. (TODO: complex)
#    4. fas_fpresign1_buyer is called to generate the aux_f_buyer.
#           1. encodings of function coefficients are created using client. encrypt. (TODO: complex)
#           2. Concrete evaluated ciphertext is generated using server.run. (TODO: complex)
#           3. export_helper is called to save the ciphertext on disk in TFHE (rust) format. (TODO: complex)
#           4. The Concrete evaluated ciphertext is returned. (TODO: simple)
#    5. fas_fpresign1 is called to generate the aux_f, nizk_proof, elgamal time, nizk prover time.
#           1. result is obtained by decrypting ct_fhe_eval using the concrete client. (TODO: complex)
#           2. result is decoded using tfhers_type.decode. (TODO: complex)
#           3. w is computed using polynomial_degree_3_var_2. (TODO: simple)
#           4. If decoded != w, ValueError is raised.
#           5. w_bits is computed.
#           6. ElGamal keys are generated using eg_setup.
#           7. w_bits are encrypted using eg_encrypt_with_random_coins_and_sk to generate ct0_w, ct1_w.
#           8. Homomorphic evaluation is performed on ct0_w, ct1_w to generate ct0_eg, ct1_eg using eg_heval.
#           9. r_eg is computed.
#           10. nizk_statement and nizk_witness are created.
#           11. nizk_prove is called to generate the nizk proof's El Gamal part.
#           12. NIZK prover's FHE part is handled externally in Rust via randomness_tracking.
#    6. fas_fpreverify1 is called to verify the nizk proof's El Gamal part.
#           1. Nizk verification's FHE part is handled externally in Rust via randomness_tracking.
#    7. fas_fpresign2 is called to generate the presig.
#    8. fas_fpreverify2 is called to verify the presig.
#    9. fas_adapt is called to generate the adapted signature.
#    10. schnorr_verify is called to verify the adapted signature.
#    11. fas_fext is called to extract the value.
############################################################

import os
from functools import partial

import click
import numpy as np
import random
import math

from utils import *
from schnorr import *
from adaptors import *
# from pke import *
from el_gamal import *
from nizk_fhe_partial import *
import settings 

from concrete import fhe
from concrete.fhe import tfhers

from typing import Any, Callable, Dict, Iterable, Optional, Tuple, Union


# # Set DEBUG to True to get a detailed debug output including
# # intermediate values during key generation, signing, and
# # verification. This is implemented via calls to the
# # debug_print_vars(settings.DEBUG) function.
# #
# # If you want to print values on an individual basis, use
# # the pretty() function, e.g., print(pretty(foo)).
# DEBUG = True
# PS: DEBUG has been moved to settings.py

# ########## Params #####################
LWE_DIM = 909
GLWE_DIM = 1
POLY_SIZE = 4096
PBS_BASE_LOG = 15
PBS_LEVEL = 2
MSG_WIDTH = 2
CARRY_WIDTH = 3
ENCRYPTION_KEY_CHOICE = tfhers.EncryptionKeyChoice.BIG
# LWE_NOISE_DISTR = 0
LWE_NOISE_DISTR = 1.0994794733558207e-6
GLWE_NOISE_DISTR = 2.168404344971009e-19
# #######################################

assert GLWE_DIM == 1, "glwe dim must be 1"

### Options ###########################
FHEUINT_PRECISION = 8
#######################################


tfhers_params = tfhers.CryptoParams(
	lwe_dimension=LWE_DIM,
	glwe_dimension=GLWE_DIM,
	polynomial_size=POLY_SIZE,
	pbs_base_log=PBS_BASE_LOG,
	pbs_level=PBS_LEVEL,
	lwe_noise_distribution=LWE_NOISE_DISTR,
	glwe_noise_distribution=GLWE_NOISE_DISTR,
	encryption_key_choice=ENCRYPTION_KEY_CHOICE,
)
tfhers_type = tfhers.TFHERSIntegerType(
	is_signed=False,
	bit_width=FHEUINT_PRECISION,
	carry_width=CARRY_WIDTH,
	msg_width=MSG_WIDTH,
	params=tfhers_params,
)

# this partial will help us create TFHERSInteger with the given type instead of calling
# tfhers.TFHERSInteger(tfhers_type, value) every time
tfhers_int = partial(tfhers.TFHERSInteger, tfhers_type)

class advertisement:
	def __init__(self):
		self.server = None
		self.evaluation_keys = None
		self.ct_fhe = None 
		self.tfhers_bridge = None

class seller_state:
	def __init__(self):
		self.client = None
		self.witness = None
		self.msk_eg = None
		self.advertisement = None

class aux_info_buyer:
	def __init__(self):
		self.ct_fhe_eval = None 

class aux_info:
	def __init__(self):
		self.mpk_eg = None
		self.ct0 = None
		self.ct1 = None

def polynomial_degree_1(x, a_0, a_1):
	return a_1 * x + a_0

def polynomial_degree_2(x, a_0, a_1, a_2):
	return a_2 * (x ** 2) + a_1 * x + a_0

def polynomial_degree_3(x, a_0, a_1, a_2, a_3):
	return a_3 * (x ** 3) + a_2 * (x ** 2) + a_1 * x + a_0

def polynomial_degree_4(x, a_0, a_1, a_2, a_3, a_4):
	return a_4 * (x ** 4) + a_3 * (x ** 3) + a_2 * (x ** 2) + a_1 * x + a_0

def polynomial_degree_5(x, a_0, a_1, a_2, a_3, a_4, a_5):
	return a_5 * (x ** 5) + a_4 * (x ** 4) + a_3 * (x ** 3) + a_2 * (x ** 2) + a_1 * x + a_0

def polynomial_degree_3_var_2(x, y, a_0, a_1, a_2, a_3, a_4, a_5, a_6, a_7, a_8, a_9):
	return a_9 * (y * y * y) + a_8 * (x * y * y) + a_7 * (x * x * y) + a_6 * (x * x * x) + a_5 * (y * y) + a_4 * (x * y) + a_3 * (x * x) + a_2 * y + a_1 * x + a_0

def polynomial_degree_4_var_2(x, y, a_0, a_1, a_2, a_3, a_4, a_5, a_6, a_7, a_8, a_9, a_10, a_11, a_12, a_13, a_14):
	return a_14 * (y * y * y * y) + a_13 * (x * y * y * y) + a_12 * (x * x * y * y) + a_11 * (x * x * x * y) + a_10 * (x * x * x * x) + a_9 * (y * y * y) + a_8 * (x * y * y) + a_7 * (x * x * y) + a_6 * (x * x * x) + a_5 * (y * y) + a_4 * (x * y) + a_3 * (x * x) + a_2 * y + a_1 * x + a_0

def polynomial_degree_1_tfhers(tfhers_x, tfhers_a_0, tfhers_a_1):
	####### TFHE-rs to Concrete #########
	x = tfhers.to_native(tfhers_x)
	a_0 = tfhers.to_native(tfhers_a_0)
	a_1 = tfhers.to_native(tfhers_a_1)

	####### Concrete Computation ########
	res = a_1 * x + a_0

	####### Concrete to TFHE-rs #########
	tfhers_res = tfhers.from_native(res, tfhers_type)
	return tfhers_res

def polynomial_degree_2_tfhers(tfhers_x, tfhers_a_0, tfhers_a_1, tfhers_a_2):
	####### TFHE-rs to Concrete #########
	x = tfhers.to_native(tfhers_x)
	a_0 = tfhers.to_native(tfhers_a_0)
	a_1 = tfhers.to_native(tfhers_a_1)
	a_2 = tfhers.to_native(tfhers_a_2)
	
	####### Concrete Computation ########
	res = a_2 * (x ** 2) + a_1 * x + a_0

	####### Concrete to TFHE-rs #########
	tfhers_res = tfhers.from_native(res, tfhers_type)
	return tfhers_res

def polynomial_degree_3_tfhers(tfhers_x, tfhers_a_0, tfhers_a_1, tfhers_a_2, tfhers_a_3):
	####### TFHE-rs to Concrete #########
	x = tfhers.to_native(tfhers_x)
	a_0 = tfhers.to_native(tfhers_a_0)
	a_1 = tfhers.to_native(tfhers_a_1)
	a_2 = tfhers.to_native(tfhers_a_2)
	a_3 = tfhers.to_native(tfhers_a_3)
	
	####### Concrete Computation ########
	res = a_3 * (x ** 3) + a_2 * (x ** 2) + a_1 * x + a_0

	####### Concrete to TFHE-rs #########
	tfhers_res = tfhers.from_native(res, tfhers_type)
	return tfhers_res

def polynomial_degree_4_tfhers(tfhers_x, tfhers_a_0, tfhers_a_1, tfhers_a_2, tfhers_a_3, tfhers_a_4):
	####### TFHE-rs to Concrete #########
	x = tfhers.to_native(tfhers_x)
	a_0 = tfhers.to_native(tfhers_a_0)
	a_1 = tfhers.to_native(tfhers_a_1)
	a_2 = tfhers.to_native(tfhers_a_2)
	a_3 = tfhers.to_native(tfhers_a_3)
	a_4 = tfhers.to_native(tfhers_a_4)
	
	####### Concrete Computation ########
	res = a_4 * (x ** 4) + a_3 * (x ** 3) + a_2 * (x ** 2) + a_1 * x + a_0

	####### Concrete to TFHE-rs #########
	tfhers_res = tfhers.from_native(res, tfhers_type)
	return tfhers_res

def polynomial_degree_5_tfhers(tfhers_x, tfhers_a_0, tfhers_a_1, tfhers_a_2, tfhers_a_3, tfhers_a_4, tfhers_a_5):
	####### TFHE-rs to Concrete #########
	x = tfhers.to_native(tfhers_x)
	a_0 = tfhers.to_native(tfhers_a_0)
	a_1 = tfhers.to_native(tfhers_a_1)
	a_2 = tfhers.to_native(tfhers_a_2)
	a_3 = tfhers.to_native(tfhers_a_3)
	a_4 = tfhers.to_native(tfhers_a_4)
	a_5 = tfhers.to_native(tfhers_a_5)
	
	####### Concrete Computation ########
	res = a_5 * (x ** 5) + a_4 * (x ** 4) + a_3 * (x ** 3) + a_2 * (x ** 2) + a_1 * x + a_0

	####### Concrete to TFHE-rs #########
	tfhers_res = tfhers.from_native(res, tfhers_type)
	return tfhers_res

def polynomial_degree_3_var_2_tfhers(tfhers_x, tfhers_y, tfhers_a_0, tfhers_a_1, tfhers_a_2, tfhers_a_3, tfhers_a_4, tfhers_a_5, tfhers_a_6, tfhers_a_7, tfhers_a_8, tfhers_a_9):
	####### TFHE-rs to Concrete #########
	x = tfhers.to_native(tfhers_x)
	y = tfhers.to_native(tfhers_y)
	a_0 = tfhers.to_native(tfhers_a_0)
	a_1 = tfhers.to_native(tfhers_a_1)
	a_2 = tfhers.to_native(tfhers_a_2)
	a_3 = tfhers.to_native(tfhers_a_3)
	a_4 = tfhers.to_native(tfhers_a_4)
	a_5 = tfhers.to_native(tfhers_a_5)
	a_6 = tfhers.to_native(tfhers_a_6)
	a_7 = tfhers.to_native(tfhers_a_7)
	a_8 = tfhers.to_native(tfhers_a_8)
	a_9 = tfhers.to_native(tfhers_a_9)
	
	####### Concrete Computation ########
	res =  a_9 * (y * y * y) + a_8 * (x * y * y) + a_7 * (x * x * y) + a_6 * (x * x * x) + a_5 * (y * y) + a_4 * (x * y) + a_3 * (x * x) + a_2 * y + a_1 * x + a_0

	####### Concrete to TFHE-rs #########
	tfhers_res = tfhers.from_native(res, tfhers_type)
	return tfhers_res

def polynomial_degree_4_var_2_tfhers(tfhers_x, tfhers_y, tfhers_a_0, tfhers_a_1, tfhers_a_2, tfhers_a_3, tfhers_a_4, tfhers_a_5, tfhers_a_6, tfhers_a_7, tfhers_a_8, tfhers_a_9, tfhers_a_10, tfhers_a_11, tfhers_a_12, tfhers_a_13, tfhers_a_14):
	####### TFHE-rs to Concrete #########
	x = tfhers.to_native(tfhers_x)
	y = tfhers.to_native(tfhers_y)
	a_0 = tfhers.to_native(tfhers_a_0)
	a_1 = tfhers.to_native(tfhers_a_1)
	a_2 = tfhers.to_native(tfhers_a_2)
	a_3 = tfhers.to_native(tfhers_a_3)
	a_4 = tfhers.to_native(tfhers_a_4)
	a_5 = tfhers.to_native(tfhers_a_5)
	a_6 = tfhers.to_native(tfhers_a_6)
	a_7 = tfhers.to_native(tfhers_a_7)
	a_8 = tfhers.to_native(tfhers_a_8)
	a_9 = tfhers.to_native(tfhers_a_9)
	a_10 = tfhers.to_native(tfhers_a_10)
	a_11 = tfhers.to_native(tfhers_a_11)
	a_12 = tfhers.to_native(tfhers_a_12)
	a_13 = tfhers.to_native(tfhers_a_13)
	a_14 = tfhers.to_native(tfhers_a_14)
	
	####### Concrete Computation ########
	res =  a_14 * (y * y * y * y) + a_13 * (x * y * y * y) + a_12 * (x * x * y * y) + a_11 * (x * x * x * y) + a_10 * (x * x * x * x) + a_9 * (y * y * y) + a_8 * (x * y * y) + a_7 * (x * x * y) + a_6 * (x * x * x) + a_5 * (y * y) + a_4 * (x * y) + a_3 * (x * x) + a_2 * y + a_1 * x + a_0

	####### Concrete to TFHE-rs #########
	tfhers_res = tfhers.from_native(res, tfhers_type)
	return tfhers_res

def export_helper(tfhers_bridge, encrypted_result, output_idx, file_path):
	# export fheuint8
	# it seems that buff is ill-formed. It's length should be a multiple of 16 but it is not.
	# In my run, it is short by 8 bytes.
	buff = tfhers_bridge.export_value(encrypted_result, output_idx=output_idx)
	# appending zero bytes at the end of buff to make its length a multiple of 16.
	padding_length = (16 - (len(buff) % 16)) % 16
	# print("buff len: {}".format(len(buff)))
	buff = buff + b'\x00' * padding_length
	# print("buff len: {}".format(len(buff)))
	# write it to file
	with open(file_path, "wb") as f:
		f.write(buff)

def generate_univariate_inputset(num_entries, wit_bound, f_bound, variables=1):
	# inputset_int = [(5, 6), (8, 7), (9, 10), (12, 5), (7, 13), (14, 15), (10, 11), (15, 12), (12, 12)]

	inputset_int = []
	for i in range(10):
		# inputset.append((random.randint(1, wit_bound-1), random.randint(1, f_bound-1), random.randint(1, f_bound-1))) # polynomial_degree_1
		# inputset.append((random.randint(1, wit_bound-1), random.randint(1, f_bound-1), random.randint(1, f_bound-1), random.randint(1, f_bound-1))) # polynomial_degree_2
		# inputset.append((random.randint(1, wit_bound-1), random.randint(1, f_bound-1), random.randint(1, f_bound-1), random.randint(1, f_bound-1), random.randint(1, f_bound-1))) # polynomial_degree_3
		# inputset.append((random.randint(1, wit_bound-1), random.randint(1, f_bound-1), random.randint(1, f_bound-1))) # polynomial_degree_3
		# First entry based on wit_bound
		first_entry = [random.randint(0, wit_bound - 1) for _ in range(variables)]
		# first_entry = random.randint(0, wit_bound - 1)
		# Next num_entries-1 entries based on f_bound
		rest_entries = [random.randint(0, f_bound - 1) for _ in range(num_entries - variables)]
		# Combine first entry and rest of the entries into a tuple
		inputset_int.append((*first_entry, *rest_entries))

	# inputset = [((tfhers_int(a), tfhers_int(b))) for a, b in inputset_int]
	inputset = [tuple(tfhers_int(x) for x in tpl) for tpl in inputset_int]
	return inputset

def ccompilee(func, parameter_encryption_statuses, inputset):
	# compiler = fhe.Compiler(compute, {"tfhers_x": "encrypted", "tfhers_y": "encrypted", "aa_0" : "clear", "aa_1": "clear", "aa_2": "clear"})
	# compiler = fhe.Compiler(compute, {"tfhers_x": "encrypted", "tfhers_y": "encrypted", "aa_0" : "clear"})
	# compiler = fhe.Compiler(compute, {"tfhers_x": "encrypted", "tfhers_y": "encrypted"})
	compiler = fhe.Compiler(func, parameter_encryption_statuses)

	circuit = compiler.compile(inputset)

	tfhers_bridge = tfhers.new_bridge(circuit)
	return circuit, tfhers_bridge

def get_encrypted_witness(client, witness, degree, variables = 1):

	if degree == 1:
		encrypted_witness, _, _ = client.encrypt(tfhers_type.encode(witness[0]), tfhers_type.encode(0), tfhers_type.encode(0)) # polynomial_degree_1
		return encrypted_witness
	if degree == 2:
		encrypted_witness, _, _ , _ = client.encrypt(tfhers_type.encode(witness[0]), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0)) # polynomial_degree_2
		return encrypted_witness
	if degree == 3:
		if variables == 1:
			encrypted_witness, _, _ , _, _ = client.encrypt(tfhers_type.encode(witness[0]), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0)) # polynomial_degree_3
			return encrypted_witness
		if variables == 2:
			encrypted_witness0, encrypted_witness1, _, _ , _, _, _, _, _, _, _, _ = client.encrypt(tfhers_type.encode(witness[0]), tfhers_type.encode(witness[1]), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0)) # polynomial_degree_3
			return encrypted_witness0, encrypted_witness1

	if degree == 4:
		if variables == 1:
			encrypted_witness, _, _ , _, _, _ = client.encrypt(tfhers_type.encode(witness[0]), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0)) # polynomial_degree_4
			return encrypted_witness
		if variables == 2:
			encrypted_witness0, encrypted_witness1, _, _ , _, _, _, _, _, _, _, _, _, _, _, _, _ = client.encrypt(tfhers_type.encode(witness[0]), tfhers_type.encode(witness[1]), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0)) # polynomial_degree_4
			return encrypted_witness0, encrypted_witness1

	if degree == 5:
		encrypted_witness, _, _ , _, _, _, _ = client.encrypt(tfhers_type.encode(witness[0]), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0), tfhers_type.encode(0)) # polynomial_degree_5
		return encrypted_witness

def fas_adgen(wit_len: int, bStatement: dict, witness: dict, func: Callable, parameter_encryption_statuses: dict, inputset: list, output_secret_key: str, concrete_keyset_path: str, rust_ct_witness: str, degree: int, variables = 1) -> (advertisement, seller_state):
	if len(bStatement) != wit_len:
		raise ValueError('fas_adgen: The statement must be list of length: {}'.format(wit_len))
	if len(witness) != wit_len:
		raise ValueError('fas_adgen: The witness must be list of length: {}'.format(wit_len))

	# (mpk_eg, msk_eg) = eg_setup()

	# compiler = fhe.Compiler(polynomial_degree_1, {"x": "encrypted", "a_0": "clear", "a_1": "clear"})
	# compiler = fhe.Compiler(polynomial_degree_2, {"x": "encrypted", "a_0": "clear", "a_1": "clear", "a_2": "clear"})
	# compiler = fhe.Compiler(polynomial_degree_3, {"x": "encrypted", "a_0": "clear", "a_1": "clear", "a_2": "clear", "a_3": "clear"})
	# circuit = compiler.compile(inputset)

	circuit, tfhers_bridge = ccompilee(func, parameter_encryption_statuses, inputset)


	circuit.client.keygen()
	circuit.client.keys.save(concrete_keyset_path)
	sk: bytes = tfhers_bridge.serialize_input_secret_key(input_idx=0)
	with open(output_secret_key, "wb") as f:
		f.write(sk)
	# circuit.client.keys.load(concrete_keyset_path)


	# the seller holds the client and will give the server to the buyer.
	client = circuit.client
	server = circuit.server
	evaluation_keys = client.evaluation_keys

	### encrypt method takes all variables as input. 
	# Since buyer slots are set to 'clear', those outputs will be same as plaintext message 0. 
	# Since seller does not know buyer's input, we just specify 0 for those slots. 
	# and don't use the resulting outputs. 
	# encrypted_witness, _, _ = client.encrypt(witness[0], 0, 0) # polynomial_degree_1
	# encrypted_witness, _, _ , _ = client.encrypt(witness[0], 0, 0, 0) # polynomial_degree_2
	# encrypted_witness, _, _ , _, _ = client.encrypt(witness[0], 0, 0, 0, 0) # polynomial_degree_3

	advt = advertisement()
	advt.server = server
	advt.evaluation_keys = evaluation_keys
	advt.tfhers_bridge = tfhers_bridge

	if variables == 1:
		encrypted_witness = get_encrypted_witness(client, witness, degree)
		# print("exporting Rust encrypted_witness")
		export_helper(tfhers_bridge, encrypted_witness, 0, rust_ct_witness)
		advt.ct_fhe = encrypted_witness 
	if variables == 2:
		encrypted_witness0, encrypted_witness1 = get_encrypted_witness(client, witness, degree, variables=2)
		# print("exporting Rust encrypted_witness")
		export_helper(tfhers_bridge, encrypted_witness0, 0, rust_ct_witness)
		advt.ct_fhe = (encrypted_witness0, encrypted_witness1) 

	### El gamal stuff: not needed here
	# r = {}
	# for i in range(faslen):
	#	 r[i] = random.randint(1, n-1)
	#	 # r[i] = random.randint(1, 10)
	# # (ct0, ct1) = eg_encrypt_with_random_coins(faslen, mpk, witness, r)
	# (ct0, ct1) = eg_encrypt_with_random_coins_and_sk(faslen, msk, witness, r)

	# advt.mpk_eg = mpk_eg 

	st = seller_state()
	st.client = client
	st.witness = witness
	# st.msk_eg = msk_eg
	st.advertisement = advt

	debug_print_vars(settings.DEBUG)
	return (advt, st)

# ## Assumes each co-ordinate of random coins is same 
# ## Assumes each co-ordinate of witness is same 
# def fas_adgen_dummy(faslen: int, bStatement: dict, witness: dict) -> (advertisement, seller_state):
# 	if len(bStatement) != faslen:
# 		raise ValueError('fas_adgen: The statement must be list of length: {}'.format(faslen))
# 	if len(witness) != faslen:
# 		raise ValueError('fas_adgen: The witness must be list of length: {}'.format(faslen))

# 	(mpk, msk) = eg_setup()

# 	# r = {}
# 	# for i in range(faslen):
# 	#	 r[i] = random.randint(1, n-1)
# 	r_val = random.randint(1, n-1)
# 	r = {}
# 	for i in range(faslen):
# 		r[i] = r_val

# 	# here we use mpk instead of msk since there is not much diff due to dummy
# 	(ct0, ct1) = eg_encrypt_with_random_coins_dummy(faslen, mpk, witness, r)
# 	advt = advertisement()
# 	advt.mpk = mpk
# 	advt.ct0 = ct0
# 	advt.ct1 = ct1
# 	st = seller_state()
# 	st.msk = msk
# 	st.witness = witness
# 	st.r = r

# 	debug_print_vars(settings.DEBUG)
# 	return (advt, st)

# passing st just so that buyer can appropriately format its inputs.
# this is due to the weird part about Concrete's abstraction.. encrypted_f0, etc are not even encrypted, 
# and just formatted appropriately using the client. Under a better abstraction, this should not be needed.
def fas_fpresign1_buyer(f_len: int, advt: advertisement, st: seller_state, f: dict, output_rust_ct: str, degree, variables = 1) -> aux_info_buyer:
	if len(f) != f_len:
		raise ValueError('fas_fpresign1: The function must be list of length: {}'.format(f_len))

	print('advt: server = {}, evaluation_keys = {}, ct_fhe = {}'.format(advt.server, advt.evaluation_keys, advt.ct_fhe))
	# Homomorphically compute ct_fhe
	# ct_fhe_eval = advt.server.run(advt.ct_fhe, f[0], f[1], evaluation_keys = advt.evaluation_keys) # polynomial_degree_1
	# ct_fhe_eval = advt.server.run(advt.ct_fhe, f[0], f[1], f[2], evaluation_keys = advt.evaluation_keys) # polynomial_degree_2
	# (ct0_fhe, ct1_fhe) = eg_heval(faslen, advt.ct0, advt.ct1, f)
	# r_fhe = compute_inner_product(st.r, f, n)
	
	### Buyer does this
	if degree == 1:
		_, encrypted_f0, encrypted_f1 = st.client.encrypt(tfhers_type.encode(witness[0]), tfhers_type.encode(f[0]), tfhers_type.encode(f[1])) # polynomial_degree_1
		ct_fhe_eval = advt.server.run(advt.ct_fhe, encrypted_f0, encrypted_f1, evaluation_keys = advt.evaluation_keys) # polynomial_degree_1
	if degree == 2:
		_, encrypted_f0, encrypted_f1 , encrypted_f2 = st.client.encrypt(tfhers_type.encode(witness[0]), tfhers_type.encode(f[0]), tfhers_type.encode(f[1]), tfhers_type.encode(f[2])) # polynomial_degree_2
		ct_fhe_eval = advt.server.run(advt.ct_fhe, encrypted_f0, encrypted_f1, encrypted_f2, evaluation_keys = advt.evaluation_keys) # polynomial_degree_2
	if degree == 3:
		if variables == 1:
			_, encrypted_f0, encrypted_f1 , encrypted_f2, encrypted_f3 = st.client.encrypt(tfhers_type.encode(witness[0]), tfhers_type.encode(f[0]), tfhers_type.encode(f[1]), tfhers_type.encode(f[2]), tfhers_type.encode(f[3])) # polynomial_degree_3
			ct_fhe_eval = advt.server.run(advt.ct_fhe, encrypted_f0, encrypted_f1, encrypted_f2, encrypted_f3, evaluation_keys = advt.evaluation_keys) # polynomial_degree_3
		if variables == 2:
			_, _, encrypted_f0, encrypted_f1 , encrypted_f2, encrypted_f3, encrypted_f4, encrypted_f5, encrypted_f6, encrypted_f7, encrypted_f8, encrypted_f9 = st.client.encrypt(tfhers_type.encode(witness[0]), tfhers_type.encode(witness[1]), tfhers_type.encode(f[0]), tfhers_type.encode(f[1]), tfhers_type.encode(f[2]), tfhers_type.encode(f[3]), tfhers_type.encode(f[4]), tfhers_type.encode(f[5]), tfhers_type.encode(f[6]), tfhers_type.encode(f[7]), tfhers_type.encode(f[8]), tfhers_type.encode(f[9])) # polynomial_degree_3
			(encrypted_x, encrypted_y) = advt.ct_fhe
			ct_fhe_eval = advt.server.run(encrypted_x, encrypted_y, encrypted_f0, encrypted_f1, encrypted_f2, encrypted_f3, encrypted_f4, encrypted_f5, encrypted_f6, encrypted_f7, encrypted_f8, encrypted_f9, evaluation_keys = advt.evaluation_keys) # polynomial_degree_3

	if degree == 4:
		if variables == 1:
			_, encrypted_f0, encrypted_f1 , encrypted_f2, encrypted_f3, encrypted_f4 = st.client.encrypt(tfhers_type.encode(witness[0]), tfhers_type.encode(f[0]), tfhers_type.encode(f[1]), tfhers_type.encode(f[2]), tfhers_type.encode(f[3]), tfhers_type.encode(f[4])) # polynomial_degree_4
			ct_fhe_eval = advt.server.run(advt.ct_fhe, encrypted_f0, encrypted_f1, encrypted_f2, encrypted_f3, encrypted_f4, evaluation_keys = advt.evaluation_keys) # polynomial_degree_4
		if variables == 2:
			_, _, encrypted_f0, encrypted_f1 , encrypted_f2, encrypted_f3, encrypted_f4, encrypted_f5, encrypted_f6, encrypted_f7, encrypted_f8, encrypted_f9, encrypted_f10, encrypted_f11, encrypted_f12, encrypted_f13, encrypted_f14 = st.client.encrypt(tfhers_type.encode(witness[0]), tfhers_type.encode(witness[1]), tfhers_type.encode(f[0]), tfhers_type.encode(f[1]), tfhers_type.encode(f[2]), tfhers_type.encode(f[3]), tfhers_type.encode(f[4]), tfhers_type.encode(f[5]), tfhers_type.encode(f[6]), tfhers_type.encode(f[7]), tfhers_type.encode(f[8]), tfhers_type.encode(f[9]), tfhers_type.encode(f[10]), tfhers_type.encode(f[11]), tfhers_type.encode(f[12]), tfhers_type.encode(f[13]), tfhers_type.encode(f[14])) # polynomial_degree_3
			(encrypted_x, encrypted_y) = advt.ct_fhe
			ct_fhe_eval = advt.server.run(encrypted_x, encrypted_y, encrypted_f0, encrypted_f1, encrypted_f2, encrypted_f3, encrypted_f4, encrypted_f5, encrypted_f6, encrypted_f7, encrypted_f8, encrypted_f9, encrypted_f10, encrypted_f11, encrypted_f12, encrypted_f13, encrypted_f14, evaluation_keys = advt.evaluation_keys) # polynomial_degree_3
	if degree == 5:
		_, encrypted_f0, encrypted_f1 , encrypted_f2, encrypted_f3, encrypted_f4, encrypted_f5 = st.client.encrypt(tfhers_type.encode(witness[0]), tfhers_type.encode(f[0]), tfhers_type.encode(f[1]), tfhers_type.encode(f[2]), tfhers_type.encode(f[3]), tfhers_type.encode(f[4]), tfhers_type.encode(f[5])) # polynomial_degree_5
		ct_fhe_eval = advt.server.run(advt.ct_fhe, encrypted_f0, encrypted_f1, encrypted_f2, encrypted_f3, encrypted_f4, encrypted_f5, evaluation_keys = advt.evaluation_keys) # polynomial_degree_5

	print("exporting Rust ciphertexts")
	export_helper(advt.tfhers_bridge, ct_fhe_eval, 0, output_rust_ct)

	aux_f_buyer = aux_info_buyer()
	aux_f_buyer.ct_fhe_eval = ct_fhe_eval
	return aux_f_buyer

def fas_fpresign1(f_len: int, advt: advertisement, st: seller_state, f: dict, aux_f_buyer: aux_info_buyer, nizk_random_messages_path: str, nizk_random_set_path: str, degree, variables = 1) -> (aux_info, nizk_proof, float, float):
	if len(f) != f_len:
		raise ValueError('fas_fpresign1: The function must be list of length: {}'.format(f_len))

	# print('advt: server = {}, evaluation_keys = {}, ct_fhe = {}'.format(advt.server, advt.evaluation_keys, advt.ct_fhe))
	# Homomorphically compute ct_fhe
	# ct_fhe_eval = advt.server.run(advt.ct_fhe, f[0], f[1], evaluation_keys = advt.evaluation_keys) # polynomial_degree_1
	# ct_fhe_eval = advt.server.run(advt.ct_fhe, f[0], f[1], f[2], evaluation_keys = advt.evaluation_keys) # polynomial_degree_2
	# (ct0_fhe, ct1_fhe) = eg_heval(faslen, advt.ct0, advt.ct1, f)
	# r_fhe = compute_inner_product(st.r, f, n)
	

	### Seller does the following
	ct_fhe_eval = aux_f_buyer.ct_fhe_eval
	result = st.client.decrypt(ct_fhe_eval)
	decoded = tfhers_type.decode(result)

	if degree == 1:
		w = polynomial_degree_1(st.witness[0], f[0], f[1])
	elif degree == 2:
		w = polynomial_degree_2(st.witness[0], f[0], f[1], f[2])
	elif degree == 3:
		if variables == 1:
			w = polynomial_degree_3(st.witness[0], f[0], f[1], f[2], f[3])
		if variables == 2:
			w = polynomial_degree_3_var_2(st.witness[0], st.witness[1], f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7], f[8], f[9])

	elif degree == 4:
		if variables == 1:
			w = polynomial_degree_4(st.witness[0], f[0], f[1], f[2], f[3], f[4])
		if variables == 2:
			w = polynomial_degree_4_var_2(st.witness[0], st.witness[1], f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7], f[8], f[9], f[10], f[11], f[12], f[13], f[14])
	elif degree == 5:
		w = polynomial_degree_5(st.witness[0], f[0], f[1], f[2], f[3], f[4], f[5])

	if (decoded != w):
		raise ValueError('fas_fpresign1: ct_fhe_eval malformed. Expected encryption of {}, got {}'.format(w, decoded))

	# w = compute_inner_product(f, st.witness, n)
	w_bits = int_to_binary_list(w)
	# print("w: {}".format(w))
	# print("w_bits: {}".format(w_bits))
	w_bits.reverse()
	# print("w_bits: {}".format(w_bits))
	(mpk_eg, msk_eg) = eg_setup()
	st.msk_eg = msk_eg

	# print('w = {}'.format(w))
	# print('w_bits = {} (len = {})'.format(w_bits, len(w_bits)))
	eg_st = time.time()
	r_w = {}
	for i in range(len(w_bits)):
		r_w[i] = random.randint(1, n-1)
	eg_it = time.time()
	# print('r_w = {} ( compute time = {})'.format(r_w, eg_it - eg_st))

		# r_w[i] = random.randint(1, 10)
	# (ct0_w, ct1_w) = eg_encrypt_with_random_coins(len(w_bits), pk_eg, w_bits, r_w)
	(ct0_w, ct1_w) = eg_encrypt_with_random_coins_and_sk(len(w_bits), msk_eg, w_bits, r_w)
	eg_et = time.time()
	# print('run time for eg_encrypt_with_random_coins_and_sk: {}'.format(eg_et - eg_it))
	eg_time = eg_et - eg_st

	# ct0 = {}
	# ct1 = {}
	# for i in range(len(w_bits)):
	# # 	(ct0_dict, ct1_dict) = eg_encrypt(1, pk_eg, w_bits[i])
	# 	(ct0_dict, ct1_dict) = eg_encrypt_with_sk(1, msk_eg, w_bits[i])
	# 	ct0[i] = ct0_dict[0]
	# 	ct1[i] = ct1_dict[0]

	# Homomorphically compute ct_eg
	power_of_2 = {}
	for i in range(len(w_bits)):
		if i == 0:
			power_of_2[i] = 1
		else:
			power_of_2[i] = 2 * power_of_2[i-1]
	(ct0_eg, ct1_eg) = eg_heval(len(w_bits), ct0_w, ct1_w, power_of_2)
	r_eg = compute_inner_product(r_w, power_of_2, n)

	aux_f = aux_info()
	aux_f.mpk_eg = mpk_eg 
	aux_f.ct0 = ct0_w
	aux_f.ct1 = ct1_w

	nizk_stmt = nizk_statement()
	# nizk_stmt.server = advt.server
	# nizk_stmt.evaluation_keys = advt.evaluation_keys
	nizk_stmt.mpk_eg = mpk_eg
	# nizk_stmt.ct_fhe = ct_fhe_eval
	nizk_stmt.ct0_eg = ct0_eg[0]
	nizk_stmt.ct1_eg = ct1_eg[0]

	nizk_wit = nizk_witness()
	nizk_wit.w = w
	nizk_wit.r_eg = r_eg
	# set to none for now.
	# nizk_wit.r_fhe = None
	nizk_st = time.time()
	pi_f = nizk_prove(nizk_stmt, nizk_wit, nizk_random_messages_path, nizk_random_set_path)
	nizk_et = time.time()
	nizk_prover_time = nizk_et - nizk_st

	debug_print_vars(settings.DEBUG)
	return (aux_f, pi_f, eg_time, nizk_prover_time)

def fas_fpreverify1(faslen: int, advt: advertisement, f: dict, aux_f: aux_info, pi_f: nizk_proof, aux_f_buyer: aux_info_buyer) -> (bool, float):
	if len(f) != faslen:
		debug_print_vars(settings.DEBUG)
		raise ValueError('fas_fpreverify1: The function must be list of length: {}'.format(faslen))

	ct_fhe_eval = aux_f_buyer.ct_fhe_eval

	# # Homomorphically compute ct_fhe
	# # ct_fhe_eval = advt.server.run(advt.ct_fhe, f[0], f[1], evaluation_keys = advt.evaluation_keys) # polynomial_degree_1
	# # ct_fhe_eval = advt.server.run(advt.ct_fhe, f[0], f[1], f[2], evaluation_keys = advt.evaluation_keys) # polynomial_degree_2
	# # (ct0_fhe, ct1_fhe) = eg_heval(faslen, advt.ct0, advt.ct1, f)
	# ct_fhe_eval = advt.server.run(advt.ct_fhe, f[0], f[1], f[2], f[3], evaluation_keys = advt.evaluation_keys) # polynomial_degree_3

	# Homomorphically compute ct_eg
	power_of_2 = {}
	for i in range(len(aux_f.ct0)):
		if i == 0:
			power_of_2[i] = 1
		else:
			power_of_2[i] = 2 * power_of_2[i-1]
	(ct0_eg, ct1_eg) = eg_heval(len(aux_f.ct0), aux_f.ct0, aux_f.ct1, power_of_2)

	nizk_stmt = nizk_statement()
	# nizk_stmt.server = advt.server
	# nizk_stmt.evaluation_keys = advt.evaluation_keys
	nizk_stmt.mpk_eg = aux_f.mpk_eg
	# nizk_stmt.ct_fhe = ct_fhe_eval
	nizk_stmt.ct0_eg = ct0_eg[0]
	nizk_stmt.ct1_eg = ct1_eg[0]

	nizk_st = time.time()
	val = nizk_verify(nizk_stmt, pi_f)
	nizk_et = time.time()
	nizk_verifier_time = nizk_et - nizk_st

	debug_print_vars(settings.DEBUG)
	return (val, nizk_verifier_time)

def fas_fpresign2(faslen: int, advt: advertisement, seckey: bytes, msg: bytes, bStatement: dict, f: dict, aux_f: aux_info) -> bytes:
	aux_rand = bytes_from_int(random.randint(1, n-1))
	debug_print_vars(settings.DEBUG)
	return as_presign(msg, seckey, aux_rand, aux_f.mpk_eg[0])

def fas_fpreverify2(faslen: int, advt: advertisement, pubkey: bytes, msg: bytes, bStatement: dict, f: dict, aux_f: aux_info, pi_f: nizk_proof, presig: bytes) -> bool:

	debug_print_vars(settings.DEBUG)
	# replace aux_f.mpk_eg[0] with the pk_eg in the local state of the seller. 
	return as_preverify(msg, pubkey, presig, aux_f.mpk_eg[0])

def fas_adapt(faslen: int, advt: advertisement, st: seller_state, pubkey: bytes, msg: bytes, bStatement: dict, witness: dict, f: dict, aux_f: aux_info, presig: bytes) -> bytes:
	if len(f) != faslen:
		raise ValueError('fas_fpresign1: The function must be list of length: {}'.format(faslen))

	sig = as_adapt(msg, pubkey, presig, aux_f.mpk_eg[0], int_from_bytes(st.msk_eg[0]))

	debug_print_vars(settings.DEBUG)
	return sig

# def fas_fext(faslen: int, advt: advertisement, pubkey: bytes, presig: bytes, sig: bytes, bStatement: list[bytes], f: list[int], aux_f: bytes, pi_f: int, bound: int, msg_dict: dict) -> int:
def fas_fext(faslen: int, advt: advertisement, pubkey: bytes, msg: bytes, presig: bytes, sig: bytes, bStatement: dict, f: dict, aux_f: aux_info, pi_f: nizk_proof, bound: int) -> int:

	# ct2 = fas_fext_offline(faslen, advt, bStatement, f, pi_f)
	# v = fas_fext_online(advt, pubkey, msg, presig, sig, bStatement, aux_f, bound, ct2)
	msk_eg = as_extract(msg, pubkey, presig, sig, aux_f.mpk_eg[0])
	msk_eg_dict = {}
	msk_eg_dict[0] = bytes_from_int(msk_eg)
	# ct0 = {}
	# ct0[0] = aux_f.ct0
	# ct1 = {}
	# ct1[0] = aux_f.ct1
	v_dict = eg_decrypt(len(aux_f.ct0), msk_eg_dict, aux_f.ct0, aux_f.ct1, 1)

	power_of_2 = {}
	for i in range(len(v_dict)):
		if i == 0:
			power_of_2[i] = 1
		else:
			power_of_2[i] = 2 * power_of_2[i-1]
	v = compute_inner_product(v_dict, power_of_2, n)

	debug_print_vars(settings.DEBUG)
	return v

if __name__ == '__main__':
	settings.init()

	# degree = 1
	# degree = 2
	degree = 3
	# degree = 4
	# degree = 5
	# variables = 1
	variables = 2

	parameter_encryption_statuses_degree_1 = {"tfhers_x": "encrypted", "tfhers_a_0": "clear", "tfhers_a_1": "clear"}
	parameter_encryption_statuses_degree_2 = {"tfhers_x": "encrypted", "tfhers_a_0": "clear", "tfhers_a_1": "clear", "tfhers_a_2": "clear"}
	parameter_encryption_statuses_degree_3 = {"tfhers_x": "encrypted", "tfhers_a_0": "clear", "tfhers_a_1": "clear", "tfhers_a_2": "clear", "tfhers_a_3": "clear"}
	parameter_encryption_statuses_degree_3_var_2 = {"tfhers_x": "encrypted", "tfhers_y": "encrypted", "tfhers_a_0": "clear", "tfhers_a_1": "clear", "tfhers_a_2": "clear", "tfhers_a_3": "clear", "tfhers_a_4": "clear", "tfhers_a_5": "clear", "tfhers_a_6": "clear", "tfhers_a_7": "clear", "tfhers_a_8": "clear", "tfhers_a_9": "clear"}
	parameter_encryption_statuses_degree_4 = {"tfhers_x": "encrypted", "tfhers_a_0": "clear", "tfhers_a_1": "clear", "tfhers_a_2": "clear", "tfhers_a_3": "clear", "tfhers_a_4": "clear"}
	parameter_encryption_statuses_degree_4_var_2 = {"tfhers_x": "encrypted", "tfhers_y": "encrypted", "tfhers_a_0": "clear", "tfhers_a_1": "clear", "tfhers_a_2": "clear", "tfhers_a_3": "clear", "tfhers_a_4": "clear", "tfhers_a_5": "clear", "tfhers_a_6": "clear", "tfhers_a_7": "clear", "tfhers_a_8": "clear", "tfhers_a_9": "clear", "tfhers_a_10": "clear", "tfhers_a_11": "clear", "tfhers_a_12": "clear", "tfhers_a_13": "clear", "tfhers_a_14": "clear"}
	parameter_encryption_statuses_degree_5 = {"tfhers_x": "encrypted", "tfhers_a_0": "clear", "tfhers_a_1": "clear", "tfhers_a_2": "clear", "tfhers_a_3": "clear", "tfhers_a_4": "clear", "tfhers_a_5": "clear"}

	len_range = []
	wit_bound_range = []
	f_bound_range = []
	if degree == 3:
		if variables == 1:
			len_range.append(4) # polynomial_degree_3
			# # combo 1
			# wit_bound_range.append(4) # polynomial_degree_3
			# f_bound_range.append(4) # polynomial_degree_3
			# combo 2
			wit_bound_range.append(5) # polynomial_degree_3
			f_bound_range.append(2) # polynomial_degree_3
		if variables == 2:
			len_range.append(10) # polynomial_degree_3
			# # combo 1
			wit_bound_range.append(3) # polynomial_degree_3
			f_bound_range.append(4) # polynomial_degree_3
		if variables == 10000:
			len_range.append(10000) # polynomial_degree_3
			# # combo 1
			wit_bound_range.append(10) # polynomial_degree_3
			f_bound_range.append(10) # polynomial_degree_3

	tdir = "fhe/interop2/"
	# tdir = "fhe/interop5/"
	output_secret_key = tdir + "concrete_sk"
	concrete_keyset_path = tdir + "concrete_keyset"
	rust_ct_witness = tdir + "tfhers_ct_witness"
	output_rust_ct = tdir + "tfhers_ct_evaluated"
	nizk_random_messages_path = tdir + "nizk_random_messages.csv"
	nizk_random_set_path = tdir + "nizk_random_set.csv"

	print('faslen wit_bound f_bound TotalBound TotalExec AdGen FPreSign1Buyer FPreSign1 ElGamal NIZK.P FPreVerify1 NIZK.V FPreSign2 FPreVerify2 Adapt Verify  FExt ActualValue')
	print('------ --------- ------- ---------- --------- ----- -------------- --------- ------  ------ ----------- ------ --------- ----------- ----- ------  ---- -----------')


	for faslen in len_range:
		for wit_bound in wit_bound_range:
			for f_bound in f_bound_range:
				bound = faslen * wit_bound * f_bound # 100000 # polynomial_degree_1
				# bound = faslen * (wit_bound ** 2) * f_bound # 100000 # polynomial_degree_2
				# bound = faslen * (wit_bound ** 3) * f_bound # 100000 # polynomial_degree_3

				inputset_degree_1 = generate_univariate_inputset(3, wit_bound, f_bound)
				inputset_degree_2 = generate_univariate_inputset(4, wit_bound, f_bound)
				inputset_degree_3 = generate_univariate_inputset(5, wit_bound, f_bound)
				inputset_degree_3_var_2 = generate_univariate_inputset(12, wit_bound, f_bound, 2)
				inputset_degree_4 = generate_univariate_inputset(6, wit_bound, f_bound)
				inputset_degree_4_var_2 = generate_univariate_inputset(17, wit_bound, f_bound, 2)
				inputset_degree_5 = generate_univariate_inputset(7, wit_bound, f_bound)

				msg = bytes_from_int(random.randint(1, n-1))
				witness = {}
				bStatement = {}
				for i in range(variables):
					witness[i] = random.randint(1, wit_bound-1)
					bStatement[i] = bytes_from_int(0)
				f = {}
				# unused because NIZK not implemented
				actual_val = 0
				# print('check1')
				for i in range(faslen):
					f_i = random.randint(1, f_bound-1)
					f[i] = f_i
					# computes polynomial f_0 + f_1 x + f_2 x^2 + ...
					actual_val = (actual_val + (((witness[0] ** i) * f_i) %n)) % n

				print("witness: {}".format(witness))
				print("f: {}".format(f))

				seckey = bytes_from_int(3)
				pubkey = pubkey_gen(seckey)
				# print('check2')
				# inputset3 = [(2, 3, 4), (0, 0, 0), (1, 6, 5), (7, 7, 2), (7, 1, 3), (3, 2, 5), (6, 1, 7), (1, 7, 0), (4, 5, 1), (5, 4, 6)]
				# inputset = []
				# for i in range(10):
				# 	# inputset.append((random.randint(1, wit_bound-1), random.randint(1, f_bound-1), random.randint(1, f_bound-1))) # polynomial_degree_1
				# 	# inputset.append((random.randint(1, wit_bound-1), random.randint(1, f_bound-1), random.randint(1, f_bound-1), random.randint(1, f_bound-1))) # polynomial_degree_2
				# 	inputset.append((random.randint(1, wit_bound-1), random.randint(1, f_bound-1), random.randint(1, f_bound-1), random.randint(1, f_bound-1), random.randint(1, f_bound-1))) # polynomial_degree_3



				start_time = time.time()

				try:
					adgen_st = time.time()
					if degree == 1:
						(advt, st) = fas_adgen(1, bStatement, witness, polynomial_degree_1_tfhers, parameter_encryption_statuses_degree_1, inputset_degree_1, output_secret_key, concrete_keyset_path, rust_ct_witness, degree=1) # polynomial_degree_1
					if degree == 2:
						(advt, st) = fas_adgen(1, bStatement, witness, polynomial_degree_2_tfhers, parameter_encryption_statuses_degree_2, inputset_degree_2, output_secret_key, concrete_keyset_path, rust_ct_witness, degree) # polynomial_degree_2
					if degree == 3:
						if variables == 1:
							(advt, st) = fas_adgen(1, bStatement, witness, polynomial_degree_3_tfhers, parameter_encryption_statuses_degree_3, inputset_degree_3, output_secret_key, concrete_keyset_path, rust_ct_witness, degree=3, variables=1) # polynomial_degree_3
						if variables == 2:
							(advt, st) = fas_adgen(variables, bStatement, witness, polynomial_degree_3_var_2_tfhers, parameter_encryption_statuses_degree_3_var_2, inputset_degree_3_var_2, output_secret_key, concrete_keyset_path, rust_ct_witness, degree=3, variables=2) # polynomial_degree_3
					if degree == 4:
						if variables == 1:
							(advt, st) = fas_adgen(1, bStatement, witness, polynomial_degree_4_tfhers, parameter_encryption_statuses_degree_4, inputset_degree_4, output_secret_key, concrete_keyset_path, rust_ct_witness, degree=4) # polynomial_degree_4
						if variables == 2:
							(advt, st) = fas_adgen(variables, bStatement, witness, polynomial_degree_4_var_2_tfhers, parameter_encryption_statuses_degree_4_var_2, inputset_degree_4_var_2, output_secret_key, concrete_keyset_path, rust_ct_witness, degree=4, variables=2) # polynomial_degree_3
					if degree == 5:
						(advt, st) = fas_adgen(1, bStatement, witness, polynomial_degree_5_tfhers, parameter_encryption_statuses_degree_5, inputset_degree_5, output_secret_key, concrete_keyset_path, rust_ct_witness, degree=5) # polynomial_degree_5

					adgen_et = time.time()
					adgen_time = adgen_et - adgen_st
					print('check3 adgen_time: {}'.format(adgen_time))

					try:

						fpresign1_buyer_st = time.time()
						aux_f_buyer = fas_fpresign1_buyer(faslen, advt, st, f, output_rust_ct, degree, variables)
						fpresign1_buyer_et = time.time()
						fpresign1_buyer_time = fpresign1_buyer_et - fpresign1_buyer_st

						try:
							fpresign1_st = time.time()
							(aux_f, pi_f, eg_time, nizk_prover_time) = fas_fpresign1(faslen, advt, st, f, aux_f_buyer, nizk_random_messages_path, nizk_random_set_path, degree, variables)
							fpresign1_et = time.time()
							fpresign1_time = fpresign1_et - fpresign1_st
							print('check4 fpresign1_time: {}'.format(fpresign1_time))

							try:
								fpreverify1_st = time.time()
								(aux_validity, nizk_verifier_time) = fas_fpreverify1(faslen, advt, f, aux_f, pi_f, aux_f_buyer)
								fpreverify1_et = time.time()
								fpreverify1_time = fpreverify1_et - fpreverify1_st
								print('check5 fpreverify1_time: {}'.format(fpreverify1_time))

								if aux_validity:
									fpresign_st = time.time()
									presig = fas_fpresign2(faslen, advt, seckey, msg, bStatement, f, aux_f)
									fpresign_et = time.time()
									fpresign_time = fpresign_et - fpresign_st
									print('check6 fpresign_time: {}'.format(fpresign_time))

									fpreverify_st = time.time()
									presig_validity = fas_fpreverify2(faslen, advt, pubkey, msg, bStatement, f, aux_f, pi_f, presig)
									fpreverify_et = time.time()
									fpreverify_time = fpreverify_et - fpreverify_st
									print('check7 fpreverify_time: {}'.format(fpreverify_time))

									if presig_validity:

										try:
											adapt_st = time.time()
											sig = fas_adapt(faslen, advt, st, pubkey, msg, bStatement, witness, f, aux_f, presig)
											adapt_et = time.time()
											adapt_time = adapt_et - adapt_st
											print('check8 adapt_time: {}'.format(adapt_time))

											try: 
												verify_st = time.time()
												sig_validity = schnorr_verify(msg, pubkey, sig)
												verify_et = time.time()
												verify_time = verify_et - verify_st
												print('check9 verify_time: {}'.format(verify_time))

												if sig_validity:
													try:
														fext_off_st = time.time()
														# ct2 = fas_fext_offline(faslen, advt, bStatement, f, pi_f)
														# extracted_val = fas_fext(faslen, advt, pubkey, msg, presig, sig, bStatement, f, aux_f, pi_f, bound)
														fext_off_et = time.time()
														fext_off_time = fext_off_et - fext_off_st
														# print('check10 fext_off_time: {}'.format(fext_off_time))

														fext_on_st = time.time()
														extracted_val = fas_fext(faslen, advt, pubkey, msg, presig, sig, bStatement, f, aux_f, pi_f, bound)
														# extracted_val = fas_fext_online(advt, pubkey, msg, presig, sig, bStatement, aux_f, bound, ct2)
														fext_on_et = time.time()
														fext_on_time = fext_on_et - fext_on_st
														# print('check10 fext_on_time: {}'.format(fext_on_time))

														if extracted_val != actual_val:
															print('fas: Extracted value INCORRECT. extracted_val: {}, actual_val: {}'.format(extracted_val, actual_val))
														else:
															print('fas: Extracted value CORRECT. extracted_val: {}, actual_val: {}, witness: {}, f: {}'.format(extracted_val, actual_val, witness, f))

														end_time = time.time()
														elapsed_time = end_time - start_time 
														# print('faslen: {} \t wit_bound: {} \t f_bound: {} \t bound: {} \t ExecTime: {:.3f} \t AdGenTime: {:.3f} \t fpresign1Time: {:.3f} \t fpreverify1Time: {:.3f} \t FPreSignTime: {:.3f} \t FPreVerifyTime: {:.3f} \t AdaptTime: {:.3f} \t VerifyTime: {:.3f} \t FExtOffTime: {:.3f} \t FExtOnTime: {:.3f}'.format(faslen, wit_bound, f_bound, bound, elapsed_time, adgen_time, fpresign1_time, fpreverify1_time, fpresign_time, fpreverify_time, adapt_time, verify_time, fext_off_time, fext_on_time))
														# print('{} \t\t {} \t {} \t 10^{} \t\t {:.3f} \t {:.3f} \t\t {:.3f} \t\t {:.3f} \t\t {:.3f} \t\t {:.3f} \t\t\t {:.3f} \t\t {:.3f} \t\t {:.3f} \t\t {:.3f}'.format(faslen, wit_bound, f_bound, int(math.log10(bound)), elapsed_time, adgen_time, fpresign1_time, fpreverify1_time, fpresign_time, fpreverify_time, adapt_time, verify_time, fext_off_time, fext_on_time))
														# print('{}	  {}		{}	  10^{}	   {:.3f}	{:.3f} {:.3f}	{:0.3f}  {:.3f}	   {:.3f}	 {:.3f}	   {:.3f} {:.3f}  {:.3f}	{}'.format(faslen, wit_bound, f_bound, int(math.log10(bound)), elapsed_time, adgen_time, fpresign1_time, eg_time, fpreverify1_time, fpresign_time, fpreverify_time, adapt_time, verify_time, fext_on_time, actual_val))
														print('{} \t{} \t{} \t10^{} \t{:.3f} \t{:.3f} \t{:.3f} \t{:.3f} \t{:0.3f} \t{:.3f} \t{:.3f} \t{:.3f} \t{:.3f} \t{:.3f} \t{:.3f} \t{:.3f} \t{:.3f} \t{}'.format(faslen, wit_bound, f_bound, int(math.log10(bound)), elapsed_time, adgen_time, fpresign1_buyer_time, fpresign1_time, eg_time, nizk_prover_time, fpreverify1_time, nizk_verifier_time, fpresign_time, fpreverify_time, adapt_time, verify_time, fext_on_time, actual_val))
													except RuntimeError as e:
														print(' * fas_fext test raised exception:', e)

												if not sig_validity:
													print('fas: Adapted signature verification FAILED')
											except RuntimeError as e:
												print(' * schnorr_verify test raised exception:', e)

										except RuntimeError as e:
											print(' * fas_adapt test raised exception:', e)

									if not presig_validity:
										print('fas: FPreVerify FAILED')

								if not aux_validity:
									print('fas: fpreverify1 FAILED')

							except RuntimeError as e:
								print(' * fas_fpreverify1 test raised exception:', e)

						except RuntimeError as e:
							print(' * fas_fpresign1 test raised exception:', e)
					except RuntimeError as e:
						print(' * fas_fpresign1_buyer test raised exception:', e)
				except RuntimeError as e:
					print(' * fas_adgen test raised exception:', e)

# === Integrated Hybrid Degree-3, N=10000 FHE Polynomial Evaluation ===

import json
from fhe_polynomial_hybrid_modularized import fhe_polynomial_evaluation_large_degree

def run_degree_3_large_variable_example():
    with open("polynomials_dataset.json", "r") as f:
        data = json.load(f)
    coeffs = data["coeffs"][:10000]
    input_vec = data["input_vec"][:10000]

    final_result, compile_time, encrypt_time, eval_time, decrypt_time = fhe_polynomial_evaluation_large_degree(
        input_vec, 
		coeffs,
        outer_chunk_size=1000,
        inner_chunk_size=250,
        max_workers=4,
    )

    print("\n=== FAS Degree 3 Large Variable Evaluation ===")
    print(f"Result: {final_result}")
    print("Timing:")
	print(f"Compile\tEncrypt\tEval\tDecrypt")
	print(f"{compile_time:.4f}\t{encrypt_time:.4f}\t{eval_time:.4f}\t{decrypt_time:.4f}")
	
    # for k, v in timings.items():
    #     print(f"{k}: {v:.4f} s")
	

