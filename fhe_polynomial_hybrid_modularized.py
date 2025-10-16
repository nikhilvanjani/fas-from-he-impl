from concrete import fhe
import time
from concurrent.futures import ThreadPoolExecutor
import json

def fhe_polynomial_evaluation_large_degree(input_vec, coeffs, outer_chunk_size=1000, inner_chunk_size=250, max_workers=4):
    assert len(input_vec) == len(coeffs)
    N = len(input_vec)
    assert N % outer_chunk_size == 0
    assert outer_chunk_size % inner_chunk_size == 0

    num_outer_chunks = N // outer_chunk_size
    num_inner_chunks = outer_chunk_size // inner_chunk_size

    def make_chunk_function():
        def chunk(xs, coeffs):
            acc = 0
            for i in range(len(xs)):
                acc += coeffs[i] * (xs[i] ** 3)
            return acc
        return chunk

    def encrypt_inner_chunk(i, outer_idx, circuit):
        offset = outer_idx * outer_chunk_size + i * inner_chunk_size
        xs_inner = input_vec[offset : offset + inner_chunk_size]
        coeffs_inner = coeffs[offset : offset + inner_chunk_size]
        return (i, circuit.encrypt(xs_inner, coeffs_inner))

    def run_inner_chunk(i, circuit, encrypted_inputs):
        return (i, circuit.run(encrypted_inputs[i]))

    def decrypt_inner_chunk(i, circuit, results):
        return (i, circuit.decrypt(results[i]))

    compile_time = 0
    encrypt_time = 0
    eval_time = 0
    decrypt_time = 0
    final_outputs = []

    func = make_chunk_function()

    for outer_idx in range(num_outer_chunks):
        outer_start = outer_idx * outer_chunk_size
        outer_end = outer_start + outer_chunk_size
        xs_chunk = input_vec[outer_start:outer_end]
        coeffs_chunk = coeffs[outer_start:outer_end]

        compiler = fhe.Compiler(func, {"xs": "encrypted", "coeffs": "clear"})
        t0 = time.time()
        circuit = compiler.compile([(xs_chunk, coeffs_chunk)])
        t1 = time.time()
        compile_time += t1 - t0

        # Encrypt
        t0 = time.time()
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            encrypted = list(executor.map(
                lambda i: encrypt_inner_chunk(i, outer_idx, circuit),
                range(num_inner_chunks)
            ))
        encrypted_inputs = {i: enc for i, enc in encrypted}
        t1 = time.time()
        encrypt_time += t1 - t0

        # Run
        t0 = time.time()
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            results = list(executor.map(
                lambda i: run_inner_chunk(i, circuit, encrypted_inputs),
                range(num_inner_chunks)
            ))
        results_dict = {i: r for i, r in results}
        t1 = time.time()
        eval_time += t1 - t0

        # Decrypt
        t0 = time.time()
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            decrypted = list(executor.map(
                lambda i: decrypt_inner_chunk(i, circuit, results_dict),
                range(num_inner_chunks)
            ))
        dec_outputs = [r for _, r in sorted(decrypted)]
        final_outputs.extend(dec_outputs)
        t1 = time.time()
        decrypt_time += t1 - t0

    return sum(final_outputs), compile_time, encrypt_time, eval_time, decrypt_time
