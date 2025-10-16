from concrete import fhe
import time
from concurrent.futures import ThreadPoolExecutor
import json

# Problem size
N = 1000
CHUNK_SIZE = 250
NUM_CHUNKS = N // CHUNK_SIZE
coeff_bound = 10
input_bound = 10
max_workers = 4

with open("polynomials_dataset.json", "r") as f:
    data = json.load(f)

# Only take the first N entries
coeffs = data["coeffs"][:N]
input_vec = data["input_vec"][:N]

# Define chunk function
def make_chunk_function():
    def chunk(xs, coeffs):
        acc = 0
        for i in range(len(xs)):
            acc += coeffs[i] * (xs[i] ** 3)
        return acc
    return chunk

def encrypt_chunk(i):
    xs_chunk = input_vec[i * CHUNK_SIZE : (i + 1) * CHUNK_SIZE]
    coeffs_chunk = coeffs[i * CHUNK_SIZE : (i + 1) * CHUNK_SIZE]
    t0 = time.time()
    x_enc = circuits[i].encrypt(xs_chunk, coeffs_chunk)
    t1 = time.time()
    return (i, x_enc, t1 - t0)


def run_chunk(i):
    x_enc = encs[i]
    t0 = time.time()
    result = circuits[i].run(x_enc)
    t1 = time.time()
    return (i, result, t1 - t0)


def decrypt_chunk(i):
    result = results[i]
    t0 = time.time()
    output = circuits[i].decrypt(result)
    t1 = time.time()
    return (i, output, t1 - t0)


if __name__ == "__main__":
    start_total = time.time()

    # === 1. Compile (serial)
    start_compile = time.time()
    func = make_chunk_function()
    circuits = []
    for i in range(NUM_CHUNKS):
        xs_chunk = input_vec[i * CHUNK_SIZE : (i + 1) * CHUNK_SIZE]
        coeffs_chunk = coeffs[i * CHUNK_SIZE : (i + 1) * CHUNK_SIZE]
        compiler = fhe.Compiler(func, {"xs": "encrypted", "coeffs": "clear"})
        circuit = compiler.compile([(xs_chunk, coeffs_chunk)])
        circuits.append(circuit)
    end_compile = time.time()
    compile_time = end_compile - start_compile

    # === 2. Encrypt (parallel using threads)
    start_encrypt = time.time()
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        encrypted = list(executor.map(encrypt_chunk, range(NUM_CHUNKS)))
    encs = {i: enc for i, enc, _ in encrypted}
    # encrypt_time = sum(t for _, _, t in encrypted)
    end_encrypt = time.time()
    encrypt_time = end_encrypt - start_encrypt

    # === 3. Evaluate (parallel using threads)
    start_eval = time.time()
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        evaluated = list(executor.map(run_chunk, range(NUM_CHUNKS)))
    results = {i: res for i, res, _ in evaluated}
    # eval_time = sum(t for _, _, t in evaluated)
    end_eval = time.time()
    eval_time = end_eval - start_eval

    # === 4. Decrypt (parallel using threads)
    start_decrypt = time.time()
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        decrypted = list(executor.map(decrypt_chunk, range(NUM_CHUNKS)))
    dec_outputs = [r for _, r, _ in sorted(decrypted)]
    # decrypt_time = sum(t for _, _, t in decrypted)
    end_decrypt = time.time()
    decrypt_time = end_decrypt - start_decrypt

    # === Final aggregation
    final_result = sum(dec_outputs)
    start_plain = time.time()
    expected_result = sum(c * (x ** 3) for c, x in zip(coeffs, input_vec))
    end_plain = time.time()
    plain_time = end_plain - start_plain
    end_total = time.time()

    # === Output
    print("\n=== Chunked FHE Execution (Threaded Encrypt/Run/Decrypt) ===")
    print(f"N, CHUNK_SIZE, coeff_bound, input_bound, max_workers  : ({N}, {CHUNK_SIZE}, {coeff_bound}, {input_bound}, {max_workers})")
    print(f"Final FHE Output     : {final_result}")
    print(f"Expected Output      : {expected_result}")
    print(f"Correct?             : {final_result == expected_result}")
    print("\n=== Timing Breakdown ===")
    print(f"Compile\tEnc\tctEval\tDec\tptEval")
    print(f"{compile_time:.4f}\t{encrypt_time:.4f}\t{eval_time:.4f}\t{decrypt_time:.4f}\t{plain_time:.6f}")
    print(f"Total Time           : {end_total - start_total:.4f} s")
