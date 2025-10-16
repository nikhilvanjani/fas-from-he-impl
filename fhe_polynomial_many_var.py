from concrete import fhe
import time
import json

# Problem size
N = 2000
coeff_bound = 10
input_bound = 10

with open("polynomials_dataset.json", "r") as f:
    data = json.load(f)

# Only take the first N entries
coeffs = data["coeffs"][:N]
input_vec = data["input_vec"][:N]

inputset = [input_vec]  # shape (N,)

# Define the FHE function
def poly_sum_x4(xs):
    acc = 0
    for i in range(N):
        acc += coeffs[i] * xs[i] ** 3
    return acc

# --- Measure compilation ---
start_compile = time.time()
compiler = fhe.Compiler(poly_sum_x4, {"xs": "encrypted"})
circuit = compiler.compile(inputset)
end_compile = time.time()

# --- Measure encryption ---
start_encrypt = time.time()
x_enc = circuit.encrypt(input_vec)
end_encrypt = time.time()

# --- Measure execution ---
start_run = time.time()
result = circuit.run(x_enc)
end_run = time.time()

# --- Measure decryption ---
start_decrypt = time.time()
output = circuit.decrypt(result)
end_decrypt = time.time()

print("FHE Output:", output)

# --- Measure cleartext computation ---
start_expected = time.time()
def compute_expected(xs, coeffs):
    return sum(c * (x ** 3) for x, c in zip(xs, coeffs))
expected = compute_expected(input_vec, coeffs)
end_expected = time.time()

print("Expected Output:", expected)
print("Outputs match:", output == expected)

# --- Report times ---
print("\n=== Timing Breakdown ===")
print(f"N, coeff_bound, input_bound : ({N}, {coeff_bound}, {input_bound})")
print(f"Compile\tEnc\tctEval\tDec\tptEval")
print(f"{end_compile - start_compile:.4f}\t{end_encrypt - start_encrypt:.4f}\t {end_run - start_run:.4f}\t{end_decrypt - start_decrypt:.4f}\t{end_expected - start_expected:.6f}")
# print(f"Compilation time            : {end_compile - start_compile:.4f} seconds")
# print(f"Encryption time             : {end_encrypt - start_encrypt:.4f} seconds")
# print(f"Execution time              : {end_run - start_run:.4f} seconds")
# print(f"Decryption time             : {end_decrypt - start_decrypt:.4f} seconds")
# print(f"Cleartext eval time         : {end_expected - start_expected:.6f} seconds")
