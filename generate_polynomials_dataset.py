import random
import json

NUM_ENTRIES = 10**5
random.seed(42)

coeffs = [random.randint(0, 10) for _ in range(NUM_ENTRIES)]
input_vec = [random.randint(0, 10) for _ in range(NUM_ENTRIES)]

with open("polynomials_dataset.json", "w") as f:
    json.dump({"coeffs": coeffs, "input_vec": input_vec}, f)