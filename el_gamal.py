############################################################
#### Author: Nikhil Vanjani
#### Email: nikhilvanjani61@gmail.com 

#### Description:
# Our implementation of El Gamal Public Key Encryption.
# msg is encoded in the exponent while encrypting it. 
# All algorithms starting with eg_* are for the original El Gamal PKE: here pk, sk are of length 1 disregard of pkelen. For encryption, the random coins sampled are of length pkelen.
# All algorithms starting with pke_* are for a variant of El Gamal PKE used for IPFE: here pk, sk are of length pkelen. For encryption, the random coins sampled are of length 1.
############################################################

import time 
import pickle
import random
import multiprocessing as mp
import numpy as np

from utils import *
from pke import *
import settings

# # Set DEBUG to True to get a detailed debug output including
# # intermediate values during key generation, signing, and
# # verification. This is implemented via calls to the
# # debug_print_vars(settings.DEBUG) function.
# #
# # If you want to print values on an individual basis, use
# # the pretty() function, e.g., print(pretty(foo)).
# DEBUG = True
# PS: DEBUG has been moved to settings.py

#### El Gamal PKE Setup: returns pk, sk
def eg_setup() -> (dict, dict):
	seckey = {}
	pubkey = {}
	# seckey_int_0 = random.randint(1,n-1)
	seckey_int_0 = random.randint(1,10)
	seckey_0 = bytes_from_int(seckey_int_0)
	seckey[0] = seckey_0
	pubkey[0] = pubkey_gen(seckey_0)

	# print("sk time: {}, pk time: {}, parallel pk time: {}".format(sk_time, pk_time, parallel_time))
	# if pubkey != pubkey_new:
	#	print("PARALLEL FAILURE: eg setup")
	debug_print_vars(settings.DEBUG)
	return (pubkey, seckey)

def eg_encrypt(pkelen: int, pubkey: dict, msg: dict) -> (dict, dict):
	if len(pubkey) != 1:
		raise ValueError('eg_encrypt: The public key must be list of length: {}'.format(1))
	if len(msg) != pkelen:
		# maybe append with zeros instead of raising error?
		raise ValueError('eg_encrypt: The message must be list of length: {}'.format(pkelen))

	# r = {}
	# ct0 = {}
	# for i in range(pkelen):
	#	r[i] = random.randint(1, n-1)
	#	ct0[i] = bytes_from_point(point_mul(G, r[i]))

	# (ct0, r) = pke_setup(pkelen)
	r = {}
	for i in range(pkelen):
		r[i] = random.randint(1, n-1)
	return eg_encrypt_with_random_coins(pkelen, pubkey, msg, r)

## Assumes each co-ordinate of random coins is same 
## Assumes each co-ordinate of msg is same 
def eg_encrypt_dummy(pkelen: int, pubkey: dict, msg: dict) -> (bytes, dict):
	# return pke_encrypt_dummy(pkelen, pubkey, msg)
	if len(pubkey) != 1:
		raise ValueError('eg_encrypt_dummy: The public key must be list of length: {}'.format(1))
	if len(msg) != pkelen:
		# maybe append with zeros instead of raising error?
		raise ValueError('pke_encrypt: The message must be list of length: {}'.format(pkelen))

	r_val = random.randint(1, n-1)
	r = {}
	for i in range(pkelen):
		r[i] = r_val

	return eg_encrypt_with_random_coins_dummy(pkelen, pubkey, msg, r)

def eg_encrypt_with_sk(pkelen: int, seckey: dict, msg: dict) -> (dict, dict):
	if len(seckey) != 1:
		raise ValueError('eg_encrypt_with_sk: The secret key must be list of length: {}'.format(1))
	if len(msg) != pkelen:
		# maybe append with zeros instead of raising error?
		raise ValueError('eg_encrypt_with_sk: The message must be list of length: {}'.format(pkelen))

	# r = {}
	# ct0 = {}
	# for i in range(pkelen):
	#	r[i] = random.randint(1, n-1)
	#	ct0[i] = bytes_from_point(point_mul(G, r[i]))

	# (ct0, r) = pke_setup(pkelen)
	r = {}
	for i in range(pkelen):
		r[i] = random.randint(1, n-1)
	return eg_encrypt_with_random_coins_and_sk(pkelen, seckey, msg, r)

def eg_encrypt_with_random_coins(pkelen: int, pubkey: dict, msg: dict, r:dict) -> (dict, dict):
	if len(pubkey) != 1:
		raise ValueError('eg_encrypt_with_random_coins: The public key must be list of length: {}'.format(1))
	if len(msg) != pkelen:
		# maybe append with zeros instead of raising error?
		raise ValueError('eg_encrypt_with_random_coins: The message must be list of length: {}'.format(pkelen))
	if len(r) != pkelen:
		# maybe append with zeros instead of raising error?
		raise ValueError('eg_encrypt_with_random_coins: The random coins must be list of length: {}'.format(pkelen))

	if pkelen <= 100:
		ct0 = {}
		ct1 = {}
		for i in range(pkelen):
			ct0[i] = bytes_from_point(point_mul(G, r[i]))
			
			pk_i = point_from_bytes(pubkey[i])
			if not is_point_on_curve(pk_i):
				raise ValueError('pke_encrypt: pk_{} must be a point on the elliptic curve.'.format(i))
			msg_i = point_mul(G, msg[i])
			ct1_i = point_add(msg_i, point_mul(pk_i, r[i]))
			ct1[i] = bytes_from_point(ct1_i)
		debug_print_vars(settings.DEBUG)
		return (ct0, ct1)
		# ct0 = {}
		# ct1 = {}
		# ct0[0] = bytes_from_point(point_mul(G, r[0]))

		# pk_0 = point_from_bytes(pubkey[0])
		# if not is_point_on_curve(pk_0):
		# 	raise ValueError('eg_encrypt_with_random_coins: pk_0 must be a point on the elliptic curve.')
		# msg_0 = point_mul(G, msg[0])
		# ct1_0 = point_add(msg_0, point_mul(pk_0, r[0]))
		# ct1[0] = bytes_from_point(ct1_0)
		# return (ct0, ct1)

	else:
		ct0 = {}
		cpu_num = os.cpu_count()
		with concurrent.futures.ProcessPoolExecutor(max_workers = cpu_num, mp_context=mp.get_context('spawn'), max_tasks_per_child = pkelen) as executor:
			ct0_list = list(executor.map(point_mul, 
				(G for i in range(pkelen)), 
				(r[i] for i in range(pkelen))
				))
		for i in range(pkelen):
			ct0[i] = bytes_from_point(ct0_list[i])

		#### ==== This is parallel but does not give numbers better than sequential ====
		# ct1 = [None]* pkelen
		# with concurrent.futures.ThreadPoolExecutor(max_workers=pkelen) as executor:
		#	futures = [executor.submit(pke_encrypt_helper, i, pubkey[i], msg[i], r, ct1) for i in range(pkelen)]
		#	results = [future.result() for future in concurrent.futures.as_completed(futures)]

		#### ==== This is parallel and gives almost same numbers as previous. Crucially, results are in order. ====
		# num CPUs 
		# print("PKE.Enc: check2: cpu_num: {}".format(cpu_num))
		# print("Number of CPUs available: {}".format(cpu_num))
		parallel_st = time.time()
		with concurrent.futures.ProcessPoolExecutor(max_workers = cpu_num, mp_context=mp.get_context('spawn'), max_tasks_per_child = pkelen) as executor:
			ct1_list = list(executor.map(pke_encrypt_helper, 
				(i for i in range(pkelen)), 
				(pubkey[0] for i in range(pkelen)),
				(msg[i] for i in range(pkelen)),
				(r[i] for i in range(pkelen))
				))
		ct1 = {}
		for i in range(pkelen):
			ct1[i] = ct1_list[i]
		parallel_et = time.time()
		parallel_time = parallel_et - parallel_st
		# print("parallel enc time using map: {}".format(parallel_time))


		debug_print_vars(settings.DEBUG)
		return (ct0, ct1)

## Assumes each co-ordinate of msg is same 
## Assumes each co-ordinate of random coins is same 
def eg_encrypt_with_random_coins_dummy(pkelen: int, pubkey: dict, msg: dict, r: dict) -> (bytes, dict):
	if len(pubkey) != 1:
		raise ValueError('eg_encrypt_with_random_coins: The public key must be list of length: {}'.format(1))
	if len(msg) != pkelen:
		# maybe append with zeros instead of raising error?
		raise ValueError('eg_encrypt_with_random_coins: The message must be list of length: {}'.format(pkelen))
	if len(r) != pkelen:
		# maybe append with zeros instead of raising error?
		raise ValueError('eg_encrypt_with_random_coins: The random coins must be list of length: {}'.format(pkelen))

	ct0_val = point_mul(G, r[0])
	ct0 = {}
	for i in range(pkelen):
		ct0[i] = bytes_from_point(ct0_val)

	ct1_val = point_add(point_mul(G, msg[0]), point_mul(point_from_bytes(pubkey[0]), r[0]))
	#### ==== This is parallel but does not give numbers better than sequential ====
	# ct1 = [None]* pkelen
	# with concurrent.futures.ThreadPoolExecutor(max_workers=pkelen) as executor:
	#	futures = [executor.submit(pke_encrypt_helper, i, pubkey[i], msg[i], r, ct1) for i in range(pkelen)]
	#	results = [future.result() for future in concurrent.futures.as_completed(futures)]

	#### ==== This is parallel and gives almost same numbers as previous. Crucially, results are in order. ====
	# num CPUs 
	# print("PKE.Enc: check2: cpu_num: {}".format(cpu_num))
	# print("Number of CPUs available: {}".format(cpu_num))
	parallel_st = time.time()
	ct1 = {}
	for i in range(pkelen):
		ct1[i] = bytes_from_point(ct1_val)
	parallel_et = time.time()
	parallel_time = parallel_et - parallel_st
	# print("parallel enc time using map: {}".format(parallel_time))


	debug_print_vars(settings.DEBUG)
	return (ct0, ct1)


def eg_encrypt_with_random_coins_and_sk(pkelen: int, seckey: dict, msg: dict, r:dict) -> (dict, dict):
	if len(seckey) != 1:
		raise ValueError('eg_encrypt_with_random_coins: The secret key must be list of length: {}'.format(1))
	if len(msg) != pkelen:
		# maybe append with zeros instead of raising error?
		raise ValueError('eg_encrypt_with_random_coins: The message must be list of length: {}'.format(pkelen))
	if len(r) != pkelen:
		# maybe append with zeros instead of raising error?
		raise ValueError('eg_encrypt_with_random_coins: The random coins must be list of length: {}'.format(pkelen))

	sk = int_from_bytes(seckey[0])

	if pkelen <= 1000:
		ct0 = {}
		ct1 = {}
		for i in range(pkelen):
			ct0[i] = bytes_from_point(point_mul(G, r[i]))
			ct1[i] = bytes_from_point(point_mul(G, r[i] * sk + msg[i]))
			# pk_i = point_from_bytes(pubkey[i])
			# if not is_point_on_curve(pk_i):
			# 	raise ValueError('pke_encrypt: pk_{} must be a point on the elliptic curve.'.format(i))
			# msg_i = point_mul(G, msg[i])
			# ct1_i = point_add(msg_i, point_mul(pk_i, r[i]))
			# ct1[i] = bytes_from_point(ct1_i)
		debug_print_vars(settings.DEBUG)
		return (ct0, ct1)

	else:
		ct0 = {}
		cpu_num = os.cpu_count()
		parallel_st0 = time.time()
		with concurrent.futures.ProcessPoolExecutor(max_workers = cpu_num, mp_context=mp.get_context('spawn'), max_tasks_per_child = pkelen) as executor:
			ct0_list = list(executor.map(point_mul, 
				(G for i in range(pkelen)), 
				(r[i] for i in range(pkelen))
				))
		parallel_it0 = time.time()
		for i in range(pkelen):
			ct0[i] = bytes_from_point(ct0_list[i])
		parallel_et0 = time.time()
		parallel_time0 = parallel_et0 - parallel_st0
		# print("parallel ct0 time using map: {} (ct0_list: {}), cpu_num = {}, max_tasks_per_child = {}".format(parallel_time0, parallel_it0 - parallel_st0, cpu_num, pkelen))

		#### ==== This is parallel but does not give numbers better than sequential ====
		# ct1 = [None]* pkelen
		# with concurrent.futures.ThreadPoolExecutor(max_workers=pkelen) as executor:
		#	futures = [executor.submit(pke_encrypt_helper, i, pubkey[i], msg[i], r, ct1) for i in range(pkelen)]
		#	results = [future.result() for future in concurrent.futures.as_completed(futures)]

		#### ==== This is parallel and gives almost same numbers as previous. Crucially, results are in order. ====
		# num CPUs 
		# print("PKE.Enc: check2: cpu_num: {}".format(cpu_num))
		# print("Number of CPUs available: {}".format(cpu_num))
		parallel_st = time.time()
		with concurrent.futures.ProcessPoolExecutor(max_workers = cpu_num, mp_context=mp.get_context('spawn'), max_tasks_per_child = pkelen) as executor:
			ct1_list = list(executor.map(point_mul, 
				(G for i in range(pkelen)), 
				((r[i] * sk + msg[i]) % n for i in range(pkelen))
				))
			# ct1_list = list(executor.map(pke_encrypt_helper, 
			# 	(i for i in range(pkelen)), 
			# 	(pubkey[0] for i in range(pkelen)),
			# 	(msg[i] for i in range(pkelen)),
			# 	(r[i] for i in range(pkelen))
			# 	))
		parallel_it = time.time()
		ct1 = {}
		for i in range(pkelen):
			# ct1[i] = ct1_list[i]
			ct1[i] = bytes_from_point(ct1_list[i])
		parallel_et = time.time()
		parallel_time = parallel_et - parallel_st
		# print("parallel ct1 time using map: {} (ct1_list: {}), cpu_num = {}, max_tasks_per_child = {}".format(parallel_time, parallel_it - parallel_st, cpu_num, pkelen))


		debug_print_vars(settings.DEBUG)
		return (ct0, ct1)

def eg_decrypt(pkelen: int, seckey: dict, ct0: dict, ct1: dict, bound: int) -> dict:
	debug_print_vars(settings.DEBUG)
	# if len(pubkey) != 1:
	#	raise ValueError('eg_decrypt: The public key must be list of length: {}'.format(1))
	if len(seckey) != 1:
		raise ValueError('eg_decrypt: The secret key must be list of length: {}'.format(1))
	if len(ct0) != pkelen:
		raise ValueError('eg_decrypt: ct0 must be list of length: {}'.format(pkelen))
	if len(ct1) != pkelen:
		raise ValueError('eg_decrypt: ct1 must be list of length: {}'.format(pkelen))

	ct0_point = {}
	for i in range(pkelen):
		ct0_point[i] = point_from_bytes(ct0[i])
		if not is_point_on_curve(ct0_point[i]):
			raise ValueError('eg_decrypt: ct0_point[{}] must be a point on the elliptic curve.'.format(i))

	if bound == 1:

		ct1_point = {}
		for i in range(pkelen):
			ct1_point[i] = point_from_bytes(ct1[i])
			if not is_point_on_curve(ct1_point[i]):
				raise ValueError('eg_decrypt: ct1_point[{}] must be a point on the elliptic curve.'.format(i))

		seckey0 = int_from_bytes(seckey[0])
		# print("seckey[0]: {}".format(seckey0))
		results = {}
		for i in range(pkelen):
			if ct1_point[i] == point_mul(ct0_point[i], seckey0):
				results[i] = 0
			else: 
				results[i] = 1
		debug_print_vars(settings.DEBUG)
		# return msg
		return results


	if bound!=1 :
		# num CPUs 
		cpu_num = os.cpu_count()
		# print("PKE.Dec: check2: cpu_num: {}".format(cpu_num))
		# print("Number of CPUs available: {}".format(cpu_num))

		#### ==== This is parallel but does not give numbers better than sequential ====
		# parallel_st = time.time()
		# MSG = [None]* pkelen
		# with concurrent.futures.ThreadPoolExecutor(max_workers = cpu_num) as executor:
		#	futures = [executor.submit(pke_decrypt_helper, i, pubkey[i], seckey[i], ct0_point, ct1[i], bound, msg_dict, MSG) for i in range(pkelen)]
		#	results = [future.result() for future in concurrent.futures.as_completed(futures)]
		# parallel_et = time.time()
		# parallel_time = parallel_et - parallel_st
		# print("parallel dec time type1: {}".format(parallel_time))

		#### ==== This is parallel and gives best numbers, but results maybe be out of order. If so, switch to map based option next ====
		# parallel_st = time.time()
		# with concurrent.futures.ProcessPoolExecutor(max_workers = cpu_num) as executor:
		#	futures = [executor.submit(pke_decrypt_helper, i, pubkey[i], seckey[i], ct0_point, ct1[i], bound, msg_dict) for i in range(pkelen)]
		#	results = [future.result() for future in futures]
		# parallel_et = time.time()
		# parallel_time = parallel_et - parallel_st
		# print("parallel dec time using submit: {}".format(parallel_time))

		#### ==== This is parallel and gives almost same numbers as previous. Crucially, results are in order. ====
		# print("Starting EG decryption...")
		parallel_st = time.time()
		with concurrent.futures.ProcessPoolExecutor(max_workers = cpu_num, mp_context=mp.get_context('spawn'), max_tasks_per_child = pkelen) as executor:
			results_list = list(executor.map(pke_decrypt_helper, 
				(i for i in range(pkelen)), 
				# (pubkey[i] for i in range(pkelen)),
				(seckey[0] for i in range(pkelen)),
				(ct0_point[i] for i in range(pkelen)),
				(ct1[i] for i in range(pkelen)),
				(bound for i in range(pkelen)),
				# (msg_dict for i in range(pkelen)),
				))
		parallel_et = time.time()
		parallel_time = parallel_et - parallel_st
		# print("parallel dec time using map: {}".format(parallel_time))
		# print("results: {}".format(results))

		#### ==== This is parallel and gives almost slightly worse running time that previous two. ====
		# parallel_st = time.time()
		# chunksize = max(1, pkelen // (4 * cpu_num))
		# with concurrent.futures.ProcessPoolExecutor(max_workers = cpu_num) as executor:
		#	results = list(executor.map(pke_decrypt_helper, 
		#	   (i for i in range(pkelen)), 
		#	   (pubkey[i] for i in range(pkelen)),
		#	   (seckey[i] for i in range(pkelen)),
		#	   (ct0_point for i in range(pkelen)),
		#	   (ct1[i] for i in range(pkelen)),
		#	   (bound for i in range(pkelen)),
		#	   (msg_dict for i in range(pkelen)),
		#	   chunksize = chunksize
		#	   ))
		# parallel_et = time.time()
		# parallel_time = parallel_et - parallel_st
		# print("parallel dec time using map: {}, chunksize: {}".format(parallel_time, chunksize))


		# parallel_st = time.time()
		# args = []
		# for i in range(pkelen):
		#	args.append((i, pubkey[i], seckey[i], ct0_point, ct1[i], bound, msg_dict))
		# with multiprocessing.Pool(cpu_num) as executor:
		#	results = executor.starmap(pke_decrypt_helper, args)
		# parallel_et = time.time()
		# parallel_time = parallel_et - parallel_st
		# print("parallel dec time using Pool.map: {}".format(parallel_time))

		# if msg != MSG:
		#	print("msg: {}".format(msg))
		#	print("MSG: {}".format(MSG))
		#	print("PARALLEL FAILURE")
		# if msg != results:
		#	print("msg: {}".format(msg))
		#	print("results: {}".format(MSG))
		#	print("PARALLEL FAILURE ============")

		results = {}
		for i in range(pkelen):
			results[i] = results_list[i]
		debug_print_vars(settings.DEBUG)
		# return msg
		return results

def eg_heval(pkelen: int, ct0: dict, ct1: dict, f: dict) -> (dict, dict):
	if len(ct0) != pkelen:
		raise ValueError('eg_heval: ct0 must be list of length: {}'.format(pkelen))
	if len(ct1) != pkelen:
		raise ValueError('eg_heval: ct1 must be list of length: {}'.format(pkelen))
	if len(f) != pkelen:
		raise ValueError('eg_heval: f must be list of length: {}'.format(pkelen))
	
	# # num CPUs 
	# cpu_num = os.cpu_count()

	# with concurrent.futures.ProcessPoolExecutor(max_workers = cpu_num, mp_context=mp.get_context('spawn'), max_tasks_per_child = pkelen) as executor:
	# 	ct0_intermediates = list(executor.map(point_mul, 
	# 		(point_from_bytes(ct0[i]) for i in range(pkelen)),
	# 		(f[i] for i in range(pkelen)),
	# 		))
	# new_ct0 = point_mul(G, 0) 
	# for i in range(pkelen):
	# 	new_ct0 = point_add(new_ct0, ct0_intermediates[i])

	# with concurrent.futures.ProcessPoolExecutor(max_workers = cpu_num, mp_context=mp.get_context('spawn'), max_tasks_per_child = pkelen) as executor:
	# 	ct1_intermediates = list(executor.map(point_mul, 
	# 		(point_from_bytes(ct1[i]) for i in range(pkelen)),
	# 		(f[i] for i in range(pkelen)),
	# 		))
	# new_ct1 = point_mul(G, 0) 
	# for i in range(pkelen):
	# 	new_ct1 = point_add(new_ct1, ct1_intermediates[i])

	Points_ct0 = {}
	Points_ct1 = {}
	for i in range(pkelen):
		Points_ct0[i] = point_from_bytes(ct0[i])
		Points_ct1[i] = point_from_bytes(ct1[i])

	if pkelen <= 1000:
		new_ct0 = point_batch_mul(pkelen, Points_ct0, f)
		new_ct1 = point_batch_mul(pkelen, Points_ct1, f)

	else:

		# (new_ct0, new_ct1) = parallel_point_batch_mul_with_shared_memory(Points_ct0, Points_ct1, f, pkelen)

		# # This improves some performance but still not 2x faster likely due to inter-process communication
		with concurrent.futures.ProcessPoolExecutor(max_workers = 2) as executor:
			# Submit tasks to the executor
			future_ct0 = executor.submit(point_batch_mul, pkelen, Points_ct0, f)
			future_ct1 = executor.submit(point_batch_mul, pkelen, Points_ct1, f)

			# Get the results
			new_ct0 = future_ct0.result()
			new_ct1 = future_ct1.result()

		# # This does not improve performance 
		# with concurrent.futures.ProcessPoolExecutor(max_workers = 2, mp_context=mp.get_context('spawn'), max_tasks_per_child = 1) as executor:
		# 	new_ct_list = list(executor.map(point_batch_mul, 
		# 		(pkelen for i in range(2)),
		# 		(Points_ct0, Points_ct1),
		# 		(f for i in range(2)),
		# 		))
		# new_ct0 = new_ct_list[0]
		# new_ct1 = new_ct_list[1]

	new_ct0_dict = {}
	new_ct0_dict[0] = new_ct0
	new_ct1_dict = {}
	new_ct1_dict[0] = new_ct1
	return (new_ct0_dict, new_ct1_dict)

# # Convert dict to a structured NumPy array
# def dict_to_structured_array(data):
#     keys = list(data.keys())
#     dtype = [(key, 'i32', len(data[key])) for key in keys]  # Adjust 'f8' for your data type
#     structured_array = np.zeros(1, dtype=dtype)
#     for key in keys:
#         structured_array[key][0] = data[key]
#     return structured_array

# def point_batch_mul_worker(shm_name, shape, dtype, pkelen, indices, f):
#     # Attach to the shared memory
#     shm = mp.shared_memory.SharedMemory(name=shm_name)
#     shared_array = np.ndarray(shape, dtype=dtype, buffer=shm.buf)
    
#     # Convert back to dict if needed
#     result_dict = {key: shared_array[key][0].tolist() for key in shared_array.dtype.names}
#     # Perform the computation only for the given indices
#     result = point_batch_mul(pkelen, shared_array[indices], f)
    
#     # Detach from the shared memory
#     shm.close()
#     return result

# def parallel_point_batch_mul_with_shared_memory(Points_ct0, Points_ct1, f, pkelen):
#     # Convert Points_ct0 and Points_ct1 to shared memory
#     Points_ct0_array = dict_to_structured_array(Points_ct0)
#     Points_ct1_array = dict_to_structured_array(Points_ct1)

#     shape_ct0 = Points_ct0_array.shape
#     shape_ct1 = Points_ct1_array.shape
#     dtype = Points_ct0_array.dtype  # Assume both arrays have the same dtype

#     shm_ct0 = mp.shared_memory.SharedMemory(create=True, size=Points_ct0_array.nbytes)
#     shm_ct1 = mp.shared_memory.SharedMemory(create=True, size=Points_ct1_array.nbytes)

#     # Copy data to shared memory
#     shared_array_ct0 = np.ndarray(shape_ct0, dtype=dtype, buffer=shm_ct0.buf)
#     shared_array_ct1 = np.ndarray(shape_ct1, dtype=dtype, buffer=shm_ct1.buf)
#     np.copyto(shared_array_ct0, Points_ct0_array)
#     np.copyto(shared_array_ct1, Points_ct1_array)

#     # Use ProcessPoolExecutor
#     with concurrent.futures.ProcessPoolExecutor(max_workers=2) as executor:
#         future_ct0 = executor.submit(
#             point_batch_mul_worker, shm_ct0.name, shape_ct0, dtype, pkelen, slice(None), f
#         )
#         future_ct1 = executor.submit(
#             point_batch_mul_worker, shm_ct1.name, shape_ct1, dtype, pkelen, slice(None), f
#         )

#         # Retrieve results
#         new_ct0 = future_ct0.result()
#         new_ct1 = future_ct1.result()

#     # Clean up shared memory
#     shm_ct0.close()
#     shm_ct0.unlink()
#     shm_ct1.close()
#     shm_ct1.unlink()

#     return (new_ct0, new_ct1)

if __name__ == '__main__':
	settings.init()

	# test_eg = True
	test_eg = True

	len_range = (1, 10, 100, 1000, 10000)
	# len_range = (1, 10)
	bound_range = []
	# bound_range.append(1000)
	# bound_range.append(10)
	bound_range.append(1)
	# bound_range.append(10000)
	# bound_range = (100, 10000, 100000)
	# bound_range = (10 ** 3, 10 ** 6, 10 ** 9)

	# bound_max = max(bound_range)
	# msg_dict = {}
	# # tmp = point_mul(G, 0)
	# # msg_dict[tmp] = 0
	# dict_st = time.time()
	# with open('msg_dict.pkl', 'rb') as fp:
	#	msg_dict = pickle.load(fp)
	# # for i in range(1, bound_max):
	# #  tmp = point_add(tmp, G)
	# #  msg_dict[tmp] = i
	# # print(msg_dict)
	# dict_et = time.time()
	# dict_time = dict_et - dict_st
	# print('DictTime: {}'.format(dict_time))

	# test_enc_only = True
	test_enc_only = False

	for pkelen in len_range:
		for bound in bound_range:
			# count_add = 0
			# count_mul = 0

			msg = {}
			for i in range(pkelen):
				# msg_i = i+1
				# msg_i = random.randint(0, 2)
				msg_i = random.randint(0, bound-1)
				msg[i] = msg_i


			st = time.time()

			setup_st = time.time()
			if test_eg:
				(pubkey, seckey) = eg_setup()
			else:
				(pubkey, seckey) = pke_setup(pkelen)
			# (pubkey, seckey) = pke_setup_sequential(pkelen)
			setup_et = time.time()
			setup_time = setup_et - setup_st
			try:
				enc_st = time.time()
				if test_eg:
					(ct0, ct1) = eg_encrypt(pkelen, pubkey, msg)
				else:
					(ct0, ct1) = pke_encrypt(pkelen, pubkey, msg)
				# (ct0, ct1) = pke_encrypt_sequential(pkelen, pubkey, msg)
				enc_et = time.time()
				enc_time = enc_et - enc_st
				if not test_enc_only:
					try:
						dec_st = time.time()
						if test_eg:
							val = eg_decrypt(pkelen, seckey, ct0, ct1, bound)
						else:
							val = pke_decrypt(pkelen, seckey, ct0, ct1, bound)
						# val = pke_decrypt_sequential(pkelen, seckey, ct0, ct1, bound)
						dec_et = time.time()
						dec_time = dec_et - dec_st
						# print('msg encrpted: {}'.format(msg))
						# print('msg decrpted: {}'.format(val))
						if val != msg:
							print('pke_decrypt test FAILED, expected {}, actual {}'.format(msg, val))
						# else: 
						#	print('SUCCESS')
						# ret = pke_decrypt_check(pkelen, pubkey, seckey, ct0, ct1, msg)
						# print(ret)
						et = time.time()
						elapsed_time = et - st 
						print('pkelen: {} \t bound: {} \t ExecTime: {:.3f} \t SetupTime: {:.3f} \t EncTime: {:.3f} \t DecTime: {:.3f}'.format(pkelen, bound, elapsed_time, setup_time, enc_time, dec_time))
						# print('pkelen: {} \t bound: {} \t ExecutionTime: {} \t SetupTime: {} \t EncTime: {} \t DecTime: {} \t countAdd: {} \t countMul: {}'.format(pkelen, bound, elapsed_time, setup_time, enc_time, dec_time, count_add, count_mul))

					except RuntimeError as e:
						print(' * pke_decrypt test raised exception:', e)
						# print(' * pke_decrypt_check test raised exception:', e)

			except RuntimeError as e:
				print(' * pke_encrypt test raised exception:', e)
			
			if test_enc_only:
				et = time.time()
				elapsed_time = et - st 
				print('pkelen: {} \t bound: {} \t ExecTime: {:.3f} \t SetupTime: {:.3f} \t EncTime: {:.3f}'.format(pkelen, bound, elapsed_time, setup_time, enc_time))

	v2 = 2
	v3 = 3
	v4 = 4
	v5 = 5
	v6 = 6
	v7 = 7
	ct0 = {}
	ct0[0] = bytes_from_point(point_mul(G, v2))
	ct0[1] = bytes_from_point(point_mul(G, v3))
	ct1 = {}
	ct1[0] = bytes_from_point(point_mul(G, v4))
	ct1[1] = bytes_from_point(point_mul(G, v5))
	f = {}
	f[0] = v6
	f[1] = v7
	(new_ct0, new_ct1) = eg_heval(2, ct0, ct1, f)
	expected_ct0 = point_mul(G, v2 * v6 + v3 * v7)
	expected_ct1 = point_mul(G, v4 * v6 + v5 * v7)
	if expected_ct0 != new_ct0[0]:
		print("eg_heval FAILED ct0")
	elif expected_ct1 != new_ct1[0]:
		print("eg_heval FAILED ct1")
	else:
		print("eg_heval PASSED")