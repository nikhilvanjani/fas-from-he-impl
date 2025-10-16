from concrete import fhe
import time
import json

# Problem size
N = 1000
CHUNK_SIZE = 100
NUM_CHUNKS = N // CHUNK_SIZE
coeff_bound = 10
input_bound = 10

with open("polynomials_dataset.json", "r") as f:
    data = json.load(f)

# Only take the first N entries
coeffs = data["coeffs"][:N]
input_vec = data["input_vec"][:N]

# Define generic chunk function (takes xs and coeffs as inputs)
def make_chunk_function():
    def chunk(xs, coeffs):
        acc = 0
        for i in range(len(xs)):
            acc += coeffs[i] * (xs[i] ** 3)
        return acc
    return chunk

partial_x_encs = []
partial_results = []
partial_outputs = []
compiled_circuits = []


start_total = time.time()

# Compile one circuit per chunk
start_compile = time.time()
for i in range(NUM_CHUNKS):
    xs_chunk = input_vec[i * CHUNK_SIZE : (i + 1) * CHUNK_SIZE]
    coeffs_chunk = coeffs[i * CHUNK_SIZE : (i + 1) * CHUNK_SIZE]

    func = make_chunk_function()
    compiler = fhe.Compiler(func, {"xs": "encrypted", "coeffs": "clear"})
    circuit = compiler.compile([(xs_chunk, coeffs_chunk)])

    compiled_circuits.append((circuit, coeffs_chunk))
end_compile = time.time()

# Encrypt each chunk
start_encrypt = time.time()
for i in range(NUM_CHUNKS):
    xs_chunk = input_vec[i * CHUNK_SIZE : (i + 1) * CHUNK_SIZE]
    coeffs_chunk = compiled_circuits[i][1]
    circuit = compiled_circuits[i][0]

    x_enc = circuit.encrypt(xs_chunk, coeffs_chunk)
    partial_x_encs.append(x_enc)
end_encrypt = time.time()
# Run each chunk
start_run = time.time()
for i in range(NUM_CHUNKS):
    circuit = compiled_circuits[i][0]
    x_enc = partial_x_encs[i]
    result = circuit.run(x_enc)
    partial_results.append(result)
end_run = time.time()
# Decrypt each chunk
start_decrypt = time.time()
for i in range(NUM_CHUNKS):
    circuit = compiled_circuits[i][0]
    result = partial_results[i]
    output = circuit.decrypt(result)
    partial_outputs.append(output)
end_decrypt = time.time()

# Aggregate final output
final_result = sum(partial_outputs)
expected_result = sum(c * (x ** 3) for c, x in zip(coeffs, input_vec))

end_total = time.time()

# Output Results
print("\n=== Chunked FHE Execution ===")
print(f"N, CHUNK_SIZE, coeff_bound, input_bound  : ({N}, {CHUNK_SIZE}, {coeff_bound}, {input_bound})")
print(f"Final FHE Output     : {final_result}")
print(f"Expected Output      : {expected_result}")
print(f"Correct?             : {final_result == expected_result}")

print("\n=== Timing Breakdown ===")
print(f"Compile\tEnc\tctEval\tDec")
print(f"{end_compile - start_compile:.4f}\t{end_encrypt - start_encrypt:.4f}\t {end_run - start_run:.4f}\t{end_decrypt - start_decrypt:.4f}")
# print(f"Compilation Time     : {end_compile - start_compile:.4f} s")
# print(f"Encryption Time      : {end_encrypt - start_encrypt:.4f} s")
# print(f"Execution Time       : {end_run - start_run:.4f} s")
# print(f"Decryption Time      : {end_decrypt - start_decrypt:.4f} s")
print(f"Total Time           : {end_total - start_total:.4f} s")
