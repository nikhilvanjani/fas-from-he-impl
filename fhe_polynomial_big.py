from concrete import fhe
import time
import json

# Problem size
N = 1000
CHUNK_SIZE = 1000
NUM_CHUNKS = N // CHUNK_SIZE
coeff_bound = 10
input_bound = 10

# Load dataset
with open("polynomials_dataset.json", "r") as f:
    data = json.load(f)

coeffs = data["coeffs"][:N]
input_vec = data["input_vec"][:N]

# Define the function to compile and execute
def make_chunk_function():
    def chunk(xs, coeffs):
        acc = 0
        for i in range(len(xs)):
            acc += coeffs[i] * (xs[i] ** 3)
        return acc
    return chunk

# Process each chunk sequentially
def process_chunk(i):
    xs_chunk = input_vec[i * CHUNK_SIZE : (i + 1) * CHUNK_SIZE]
    coeffs_chunk = coeffs[i * CHUNK_SIZE : (i + 1) * CHUNK_SIZE]
    func = make_chunk_function()

    t0 = time.time()
    compiler = fhe.Compiler(func, {"xs": "encrypted", "coeffs": "clear"})
    circuit = compiler.compile([(xs_chunk, coeffs_chunk)])
    t1 = time.time()

    enc_inputs = circuit.encrypt(xs_chunk, coeffs_chunk)
    t2 = time.time()

    result = circuit.run(enc_inputs)
    t3 = time.time()

    decrypted = circuit.decrypt(result)
    t4 = time.time()

    return {
        "result": decrypted,
        "compile_time": t1 - t0,
        "encrypt_time": t2 - t1,
        "eval_time": t3 - t2,
        "decrypt_time": t4 - t3
    }

# === Main execution ===
if __name__ == "__main__":
    start_total = time.time()

    total_compile = 0
    total_encrypt = 0
    total_eval = 0
    total_decrypt = 0
    partial_outputs = []

    for i in range(NUM_CHUNKS):
        res = process_chunk(i)
        partial_outputs.append(res["result"])
        total_compile += res["compile_time"]
        total_encrypt += res["encrypt_time"]
        total_eval += res["eval_time"]
        total_decrypt += res["decrypt_time"]

    final_result = sum(partial_outputs)
    expected_result = sum(c * (x ** 3) for c, x in zip(coeffs, input_vec))
    end_total = time.time()

    # === Output summary ===
    print("\n=== Chunked FHE Execution (Sequential) ===")
    print(f"N, CHUNK_SIZE, coeff_bound, input_bound  : ({N}, {CHUNK_SIZE}, {coeff_bound}, {input_bound})")
    print(f"Final FHE Output     : {final_result}")
    print(f"Expected Output      : {expected_result}")
    print(f"Correct?             : {final_result == expected_result}")

    print("\n=== Timing Breakdown ===")
    print(f"Compile\tEncrypt\tEval\tDecrypt\tTotal")
    print(f"{total_compile:.4f}\t{total_encrypt:.4f}\t{total_eval:.4f}\t{total_decrypt:.4f}\t{end_total - start_total:.4f}")

