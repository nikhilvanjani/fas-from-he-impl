############################################################
#### Description:
# Our implementation of NIZK for FAS for linear functions (Sigma protocol converted to NIZK via Fiat-Shamir transform).
# TODO: describe the relation 
############################################################

from utils import *

class nizk_statement:
	def __init__(self):
		self.mpk = None
		self.pk_eg = None
		self.ct0_hat = None
		self.ct1_hat = None
		self.ct0_tilde = None
		self.ct1_tilde = None

class nizk_witness:
	def __init__(self):
		self.msk = None
		self.sk_eg = None
		self.r_hat = None
		self.r_tilde = None
		self.w = None

class nizk_proof:
	def __init__(self):
		self.a1 = None
		self.a2 = None
		self.a3 = None
		self.a4 = None
		self.a5 = None
		self.a6 = None
		self.a7 = None
		self.c = None
		self.w1 = None
		self.w2 = None
		self.w3 = None
		self.w4 = None
		self.w5 = None

def nizk_prove(stmt: nizk_statement, wit: nizk_witness) -> nizk_proof:
	pi = nizk_proof()
	# print("r_hat: {}".format(wit.r_hat))
	# print("r_tilde: {}".format(wit.r_tilde))

	k1 = random.randint(1, n-1)
	# k1 = random.randint(1, 10)
	k2 = random.randint(1, n-1)
	k3 = random.randint(1, n-1)
	k4 = random.randint(1, n-1)
	pi.a1 = point_mul(G, k1)
	pi.a2 = point_mul(G, k2)
	pi.a3 = point_mul(G, k3)
	pi.a4 = point_mul(G, k4)

	k5 = random.randint(1, n-1)
	pi.a5 = point_mul(G, k5)
	pi.a6 = point_mul(stmt.ct0_hat, k1)
	pi.a7 = point_mul(stmt.ct0_tilde, k2)
	# pi.a5 = point_add(point_mul(stmt.ct0_hat, k1), point_mul(stmt.ct0_tilde, n-k2))

	# TODO: replace with hash evaluation
	pi.c = random.randint(1, n-1)
	# pi.c = random.randint(1, 10)
	pi.z1 = (pi.c * int_from_bytes(wit.msk[0]) + k1) % n
	pi.z2 = (pi.c * int_from_bytes(wit.sk_eg[0]) + k2) % n
	pi.z3 = (pi.c * wit.r_hat + k3) % n
	pi.z4 = (pi.c * wit.r_tilde + k4) % n

	pi.z5 = (pi.c * wit.w + k5) % n
	# pi.z5 = (pi.c * wit.w + k5) % n

	debug_print_vars(settings.DEBUG)

	return pi

def nizk_verify(stmt: nizk_statement, pi: nizk_proof) -> bool:
	debug_print_vars(settings.DEBUG)
	# print("check")
	if (point_mul(G, pi.z1) != point_add(pi.a1, point_mul(point_from_bytes(stmt.mpk[0]), pi.c))):
		return False
	# print("check")
	if (point_mul(G, pi.z2) != point_add(pi.a2, point_mul(point_from_bytes(stmt.pk_eg[0]), pi.c))):
		return False
	# print("check")
	if (point_mul(G, pi.z3) != point_add(pi.a3, point_mul(stmt.ct0_hat, pi.c))):
		return False
	# print("check")
	if (point_mul(G, pi.z4) != point_add(pi.a4, point_mul(stmt.ct0_tilde, pi.c))):
		return False
	# print("check")
	# print("z1: {}".format(pi.z1))
	# print("z2: {}".format(pi.z2))
	# print("z5: {}".format(pi.z5))
	# print("a5: {}".format(pi.a5))
	# print("a6: {}".format(pi.a6))
	# print("a7: {}".format(pi.a7))
	# print("c: {}".format(pi.c))
	# print("ct0_hat: {}".format(stmt.ct0_hat))
	# print("ct1_hat: {}".format(stmt.ct1_hat))
	# print("ct0_tilde: {}".format(stmt.ct0_tilde))
	# print("ct1_tilde: {}".format(stmt.ct1_tilde))
	if (point_add(point_mul(G, pi.z5), point_mul(stmt.ct0_hat, pi.z1)) != point_add(pi.a5, point_add(pi.a6, point_mul(stmt.ct1_hat, pi.c)))):
		return False
	# print("check")
	if (point_add(point_mul(G, pi.z5), point_mul(stmt.ct0_tilde, pi.z2)) != point_add(pi.a5, point_add(pi.a7, point_mul(stmt.ct1_tilde, pi.c)))):
		return False
	# if (point_add(point_mul(stmt.ct0_hat, pi.z1), point_mul(stmt.ct1_tilde, pi.c)) != point_add(pi.a5, point_add(point_mul(stmt.ct0_tilde, pi.z2), point_mul(stmt.ct1_hat, pi.c)))):
	# 	return False
	# print("check")
	return True

