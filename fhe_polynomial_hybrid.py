from concrete import fhe
import time
from concurrent.futures import ThreadPoolExecutor
import json

# === Config ===
N = 10000
OUTER_CHUNK_SIZE = 1000
INNER_CHUNK_SIZE = 250
NUM_OUTER_CHUNKS = N // OUTER_CHUNK_SIZE
NUM_INNER_PER_OUTER = OUTER_CHUNK_SIZE // INNER_CHUNK_SIZE
coeff_bound = 10
input_bound = 10
max_workers = 4

# === Load dataset ===
with open("polynomials_dataset.json", "r") as f:
    data = json.load(f)
coeffs = data["coeffs"][:N]
input_vec = data["input_vec"][:N]

# === Function ===
def make_chunk_function():
    def chunk(xs, coeffs):
        acc = 0
        for i in range(len(xs)):
            acc += coeffs[i] * (xs[i] ** 3)
        return acc
    return chunk

# === Main driver ===
start_total = time.time()

final_outputs = []
total_compile_time = 0.0
total_encrypt_time = 0.0
total_eval_time = 0.0
total_decrypt_time = 0.0

for outer_i in range(NUM_OUTER_CHUNKS):
    start_chunk = outer_i * OUTER_CHUNK_SIZE
    end_chunk = (outer_i + 1) * OUTER_CHUNK_SIZE
    xs_chunk = input_vec[start_chunk:end_chunk]
    coeffs_chunk = coeffs[start_chunk:end_chunk]

    xs_inner_list = []
    coeffs_inner_list = []
    circuits = []

    # === 1. Compile (sequential inner)
    func = make_chunk_function()
    start_compile = time.time()
    for inner_i in range(NUM_INNER_PER_OUTER):
        start_inner = inner_i * INNER_CHUNK_SIZE
        end_inner = (inner_i + 1) * INNER_CHUNK_SIZE
        xs_inner = xs_chunk[start_inner:end_inner]
        coeffs_inner = coeffs_chunk[start_inner:end_inner]

        xs_inner_list.append(xs_inner)
        coeffs_inner_list.append(coeffs_inner)

        compiler = fhe.Compiler(func, {"xs": "encrypted", "coeffs": "clear"})
        circuit = compiler.compile([(xs_inner, coeffs_inner)])
        circuits.append(circuit)
    end_compile = time.time()
    total_compile_time += end_compile - start_compile

    # === 2. Encrypt
    def encrypt_inner(i):
        return (i, circuits[i].encrypt(xs_inner_list[i], coeffs_inner_list[i]))

    start_encrypt = time.time()
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        encrypted = list(executor.map(encrypt_inner, range(NUM_INNER_PER_OUTER)))
    encs = {i: enc for i, enc in encrypted}
    end_encrypt = time.time()
    total_encrypt_time += end_encrypt - start_encrypt

    # === 3. Evaluate
    def run_inner(i):
        return (i, circuits[i].run(encs[i]))

    start_eval = time.time()
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        evaluated = list(executor.map(run_inner, range(NUM_INNER_PER_OUTER)))
    results = {i: res for i, res in evaluated}
    end_eval = time.time()
    total_eval_time += end_eval - start_eval

    # === 4. Decrypt
    def decrypt_inner(i):
        return (i, circuits[i].decrypt(results[i]))

    start_decrypt = time.time()
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        decrypted = list(executor.map(decrypt_inner, range(NUM_INNER_PER_OUTER)))
    dec_outputs = [r for _, r in sorted(decrypted)]
    end_decrypt = time.time()
    total_decrypt_time += end_decrypt - start_decrypt

    final_outputs.extend(dec_outputs)

# === Final aggregation
final_result = sum(final_outputs)
start_plain = time.time()
expected_result = sum(c * (x ** 3) for c, x in zip(coeffs, input_vec))
end_plain = time.time()
plain_eval_time = end_plain - start_plain
end_total = time.time()

# === Output
print("\n=== Hybrid FHE Execution (Sequential outer, Threaded inner per step) ===")
print(f"N, OUTER, INNER, coeff_bound, input_bound, max_workers: ({N}, {OUTER_CHUNK_SIZE}, {INNER_CHUNK_SIZE}, {coeff_bound}, {input_bound}, {max_workers})")
print(f"Final FHE Output     : {final_result}")
print(f"Expected Output      : {expected_result}")
print(f"Correct?             : {final_result == expected_result}")
print("\n=== Timing Breakdown ===")
print(f"Compile\tEncrypt\tEval\tDecrypt\tPlainEval")
print(f"{total_compile_time:.4f}\t{total_encrypt_time:.4f}\t{total_eval_time:.4f}\t{total_decrypt_time:.4f}\t{plain_eval_time:.6f}")
print(f"Total Time           : {end_total - start_total:.4f} s")
