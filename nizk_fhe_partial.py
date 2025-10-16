############################################################
#### Description:
# Our implementation of NIZK for FAS for linear functions (Sigma protocol converted to NIZK via Fiat-Shamir transform).
# TODO: describe the relation 
############################################################

from utils import *
from el_gamal import *
import random
import csv

SECURITY_LEVEL_BITS = 40

class nizk_statement:
	def __init__(self):
		self.mpk_eg = None
		self.ct0_eg = None
		self.ct1_eg = None

class nizk_witness:
	def __init__(self):
		self.w = None
		self.r_eg = None

class nizk_proof:
	def __init__(self):
		self.ct0_dict = None 
		self.ct1_dict = None
		self.I = None		
		self.msg_dict_opened = None		
		self.randomness_dict_opened = None		
		self.msg_dict_unopened = None		
		self.randomness_dict_unopened = None		

# def nizk_prove(stmt: nizk_statement, wit: nizk_witness) -> nizk_proof:
# 	pi = nizk_proof()
# 	ct0_dict = {}
# 	ct1_dict = {}
# 	msg_dict = {}
# 	randomness_dict = {}
# 	for i in range(2 * SECURITY_LEVEL_BITS):
# 		msg_dict[i] = random.randint(1, n-1)
# 		randomness_dict[i] = random.randint(1, n-1)
# 	(ct0, ct1) = eg_encrypt_with_random_coins(2 * SECURITY_LEVEL_BITS, stmt.mpk_eg, msg_dict, randomness_dict)
# 	pi.ct0_dict = ct0 
# 	pi.ct1_dict = ct1 

# 	pi.I = [0] * (SECURITY_LEVEL_BITS) + [1] * (SECURITY_LEVEL_BITS)
# 	random.shuffle(pi.I)

# 	pi.msg_dict_opened = {}
# 	pi.randomness_dict_opened = {}
# 	pi.msg_dict_unopened = {}
# 	pi.randomness_dict_unopened = {}
# 	for i in range(SECURITY_LEVEL_BITS):
# 		if pi.I[i] == 0:
# 			# pi.I[i] = 0 means unopened
# 			pi.msg_dict_opened[i] = msg_dict[i]
# 			pi.randomness_dict_opened[i] = randomness_dict[i]
# 		else:
# 			# pi.I[i] = 1 means opened
# 			pi.msg_dict_unopened[i] = msg_dict[i] + wit.w
# 			pi.randomness_dict_unopened[i] = randomness_dict[i] + wit.r_eg

# 	debug_print_vars(settings.DEBUG)
# 	return pi


def nizk_prove(stmt: nizk_statement, wit: nizk_witness, random_messages_path: str, random_set_path: str) -> nizk_proof:
	pi = nizk_proof()
	pi.ct0_dict = {}
	pi.ct1_dict = {}
	msg_dict = {}
	randomness_dict = {}
	for i in range(2 * SECURITY_LEVEL_BITS):
		# msg = random.randint(1, n-1)
		msg = random.randint(1, (2**8)-1)
		randomness = random.randint(1, n-1)
		msg_dict[i] = msg
		randomness_dict[i] = randomness
		(ct0, ct1) = eg_encrypt_with_random_coins(1, stmt.mpk_eg, {0: msg}, {0: randomness})
		pi.ct0_dict[i] = ct0[0] 
		pi.ct1_dict[i] = ct1[0] 

	pi.I = [0] * (SECURITY_LEVEL_BITS) + [1] * (SECURITY_LEVEL_BITS)
	random.shuffle(pi.I)

	with open(random_messages_path, "w", newline="") as file:
		writer = csv.writer(file)
		for i in range(2 * SECURITY_LEVEL_BITS):
			writer.writerow([msg_dict[i]])
	with open(random_set_path, "w", newline="") as file:
		writer = csv.writer(file)
		for i in range(2 * SECURITY_LEVEL_BITS):
			writer.writerow([pi.I[i]])

	pi.msg_dict_opened = {}
	pi.randomness_dict_opened = {}
	pi.msg_dict_unopened = {}
	pi.randomness_dict_unopened = {}
	for i in range(SECURITY_LEVEL_BITS):
		if pi.I[i] == 0:
			# pi.I[i] = 0 means opened
			pi.msg_dict_opened[i] = msg_dict[i]
			pi.randomness_dict_opened[i] = randomness_dict[i]
		else:
			# pi.I[i] = 1 means unopened
			pi.msg_dict_unopened[i] = msg_dict[i] + wit.w
			pi.randomness_dict_unopened[i] = randomness_dict[i] + wit.r_eg

	debug_print_vars(settings.DEBUG)
	return pi
def nizk_verify(stmt: nizk_statement, pi: nizk_proof) -> bool:
	# print("nizk_verify...")
	ct0_eg_point = stmt.ct0_eg
	ct1_eg_point = stmt.ct1_eg

	for i in range(SECURITY_LEVEL_BITS):
		if pi.I[i] == 0:
			# print("nizk_verify... pi.I[{}] = {}".format(i, pi.I[i]))
			# opened values
			msg = {}
			randomness = {}
			msg[0] = pi.msg_dict_opened[i]
			randomness[0] = pi.randomness_dict_opened[i]
			(ct0, ct1) = eg_encrypt_with_random_coins(1, stmt.mpk_eg, msg, randomness)
			if ct0[0] != pi.ct0_dict[i]:
				return False
			if ct1[0] != pi.ct1_dict[i]:
				return False
		else:
			# print("nizk_verify... pi.I[{}] = {}".format(i, pi.I[i]))
			# unopened values
			msg = {}
			randomness = {}
			msg[0] = pi.msg_dict_unopened[i]
			randomness[0] = pi.randomness_dict_unopened[i]
			(ct0, ct1) = eg_encrypt_with_random_coins(1, stmt.mpk_eg, msg, randomness)
			if point_from_bytes(ct0[0]) != point_add(point_from_bytes(pi.ct0_dict[i]), ct0_eg_point):
				return False
			if point_from_bytes(ct1[0]) != point_add(point_from_bytes(pi.ct1_dict[i]), ct1_eg_point):
				return False

	debug_print_vars(settings.DEBUG)
	return True









