# from zama_concrete.frontends.concrete_python.concrete import fhe
from concrete import fhe
# from zama_concrete_ml.src.concrete.ml.deployment import FHEModelDev, FHEModelClient, FHEModelServer

import trace
import ipdb

inputset2 = [(2, 3), (0, 0), (1, 6), (7, 7), (7, 1), (3, 2), (6, 1), (1, 7), (4, 5), (5, 4)]
inputset3 = [(2, 3, 4), (0, 0, 0), (1, 6, 5), (7, 7, 2), (7, 1, 3), (3, 2, 5), (6, 1, 7), (1, 7, 0), (4, 5, 1), (5, 4, 6)]
inputset4 = [(2, 3, 4, 0), (0, 0, 0, 1), (1, 6, 5, 2), (7, 7, 2, 3), (7, 1, 3, 4), (3, 2, 5, 5), (6, 1, 7, 6), (1, 7, 0, 7), (4, 5, 1, 3), (5, 4, 6, 4)]
inputset5 = [(2, 3, 4, 0, 2), (0, 0, 0, 1, 3), (1, 6, 5, 2, 5), (7, 7, 2, 3, 0), (7, 1, 3, 4, 5), (3, 2, 5, 5, 5), (6, 1, 7, 6, 2), (1, 7, 0, 7, 7), (4, 5, 1, 3, 1), (5, 4, 6, 4, 0)]

def add(x, y):
    return x + y

def add3(x, y, z):
    return x + y + z

def mult(x, y):
    return x * y

def polynomial_degree_1(x, a_0, a_1):
    return a_1 * x + a_0

def polynomial_degree_2(x, a_0, a_1, a_2):
    return a_2 * (x ** 2) + a_1 * x + a_0

def polynomial_degree_3(x, a_0, a_1, a_2, a_3):
    return a_3 * (x ** 3) + a_2 * (x ** 2) + a_1 * x + a_0

def fhe_run_with_two_inputs_client_server(compiler, inputset, x, y):

    print(f"Compilation...")
    circuit = compiler.compile(inputset)
    client = circuit.client
    server = circuit.server

    print(f"Key generation...")
    client.keygen()

    print(f"Homomorphic evaluation...")
    encrypted_x, encrypted_y = client.encrypt(x, y)
    evaluation_keys = client.evaluation_keys
    encrypted_result = server.run(encrypted_x, encrypted_y, evaluation_keys = evaluation_keys)
    # print("Encrypted result: {}".format(encrypted_result.serialize()))
    encrypted_result1 = server.run(encrypted_x, encrypted_y, evaluation_keys = evaluation_keys)
    # print("Encrypted result: {}".format(encrypted_result1.serialize()))
    if encrypted_result.serialize() == encrypted_result1.serialize():
        print('results match for two runs of FHE eval? YES')
    else:
        print('results match for two runs of FHE eval? NO')

    result = client.decrypt(encrypted_result)
    return result

def fhe_run_with_two_inputs(compiler, inputset, x, y):

    print(f"Compilation...")
    circuit = compiler.compile(inputset)

    print(f"Key generation...")
    circuit.keygen()

    print(f"Homomorphic evaluation...")
    encrypted_x, encrypted_y = circuit.encrypt(x, y)
    print("encrypted_x: {}".format(encrypted_x))
    # encrypted_x1, encrypted_y1 = circuit.encrypt(x, y)
    # if encrypted_x.serialize() == encrypted_x1.serialize():
    #     print('results match for two runs of encrypted_x? YES')
    # else:
    #     print('results match for two runs of encrypted_x? NO')
    # if encrypted_y.serialize() == encrypted_y1.serialize():
    #     print('results match for two runs of encrypted_y? YES')
    # else:
    #     print('results match for two runs of encrypted_y? NO')
    encrypted_result = circuit.run(encrypted_x, encrypted_y)
    # encrypted_result1 = circuit.run(encrypted_x, encrypted_y)
    # if encrypted_result.serialize() == encrypted_result1.serialize():
    #     print('results match for two runs of FHE eval? YES')
    # else:
    #     print('results match for two runs of FHE eval? NO')
    result = circuit.decrypt(encrypted_result)
    return result

def fhe_run_with_three_inputs_client_server(compiler, inputset, x, y, z):

    print(f"Compilation...")
    circuit = compiler.compile(inputset)
    client = circuit.client
    server = circuit.server

    print(f"Key generation...")
    client.keygen()

    print(f"Homomorphic evaluation...")
    # encrypted_x = client.encrypt(x)
    encrypted_x, encrypted_y, encrypted_z = client.encrypt(x, y, z)
    evaluation_keys = client.evaluation_keys
    encrypted_result = server.run(encrypted_x, y, z, evaluation_keys = evaluation_keys)
    # encrypted_result = server.run(encrypted_x, encrypted_y, encrypted_z, evaluation_keys = evaluation_keys)
    # print("Encrypted result: {}".format(encrypted_result.serialize()))
    encrypted_result1 = server.run(encrypted_x, encrypted_y, encrypted_z, evaluation_keys = evaluation_keys)
    # print("Encrypted result: {}".format(encrypted_result1.serialize()))
    if encrypted_result.serialize() == encrypted_result1.serialize():
        print('results match for two runs of FHE eval? YES')
    else:
        print('results match for two runs of FHE eval? NO')

    result = client.decrypt(encrypted_result)
    return result

def fhe_run_with_three_inputs(compiler, inputset, x, y, z):

    print(f"Compilation...")
    circuit = compiler.compile(inputset)

    print(f"Key generation...")
    circuit.keygen()

    print(f"Homomorphic evaluation...")
    encrypted_x, encrypted_y, encrypted_z = circuit.encrypt(x, y, z)
    encrypted_result = circuit.run(encrypted_x, encrypted_y, encrypted_z)
    encrypted_result1 = circuit.run(encrypted_x, encrypted_y, encrypted_z)
    if encrypted_result.serialize() == encrypted_result1.serialize():
        print('results match for two runs of FHE eval? YES')
    else:
        print('results match for two runs of FHE eval? NO')
    result = circuit.decrypt(encrypted_result)
    return result

def fhe_run_with_four_inputs(compiler, inputset, x, y, z, u):

    print(f"Compilation...")
    circuit = compiler.compile(inputset)

    print(f"Key generation...")
    circuit.keygen()

    print(f"Homomorphic evaluation...")
    encrypted_x, encrypted_y, encrypted_z, encrypted_u = circuit.encrypt(x, y, z, u)
    encrypted_result = circuit.run(encrypted_x, encrypted_y, encrypted_z, encrypted_u)
    encrypted_result1 = circuit.run(encrypted_x, encrypted_y, encrypted_z, encrypted_u)
    if encrypted_result.serialize() == encrypted_result1.serialize():
        print('results match for two runs of FHE eval? YES')
    else:
        print('results match for two runs of FHE eval? NO')
    result = circuit.decrypt(encrypted_result)
    return result

def fhe_run_with_five_inputs(compiler, inputset, x, y, z, u, v):

    print(f"Compilation...")
    circuit = compiler.compile(inputset)

    print(f"Key generation...")
    circuit.keygen()

    print(f"Homomorphic evaluation...")
    encrypted_x, encrypted_y, encrypted_z, encrypted_u, encrypted_v = circuit.encrypt(x, y, z, u, v)
    encrypted_result = circuit.run(encrypted_x, encrypted_y, encrypted_z, encrypted_u, encrypted_v)
    encrypted_result1 = circuit.run(encrypted_x, encrypted_y, encrypted_z, encrypted_u, encrypted_v)
    if encrypted_result.serialize() == encrypted_result1.serialize():
        print('results match for two runs of FHE eval? YES')
    else:
        print('results match for two runs of FHE eval? NO')
    result = circuit.decrypt(encrypted_result)
    return result

x = 2
y = 6
z = 3

def test_encrypt_trace():
    compiler = fhe.Compiler(add, {"x": "encrypted", "y": "clear"})
    print(f"Compilation...")
    circuit = compiler.compile(inputset2)
    print(f"Key generation...")
    circuit.keygen()
    print(f"Homomorphic evaluation...")
    encrypted_x, encrypted_y = circuit.encrypt(x, y)

def test_add_once():
    compiler = fhe.Compiler(add, {"x": "encrypted", "y": "encrypted"})
    result = fhe_run_with_two_inputs(compiler, inputset2, x, y)
    assert result == add(x, y)
    print('check')

def test_add():
    compiler = fhe.Compiler(add, {"x": "encrypted", "y": "encrypted"})
    result = fhe_run_with_two_inputs(compiler, inputset2, x, y)
    assert result == add(x, y)
    print('check')

    compiler2 = fhe.Compiler(add, {"x": "clear", "y": "encrypted"})
    result2 = fhe_run_with_two_inputs(compiler2, inputset2, x, y)
    assert result2 == add(x, y)
    print('check2')

    compiler3 = fhe.Compiler(add, {"x": "encrypted", "y": "clear"})
    result3 = fhe_run_with_two_inputs(compiler3, inputset2, x, y)
    assert result3 == add(x, y)
    print('check3')

    # # this should fail when compiler.compile(...) is called inside fhe_run_with_two_inputs 
    # # because at least one of the inputs needs to be encrypted.
    # compiler4 = fhe.Compiler(add, {"x": "clear", "y": "clear"})
    # print('check4')
    # result4 = fhe_run_with_two_inputs(compiler4, x, y)
    # assert result4 == add(x, y)
    # print('check4.1')

    compiler_eee = fhe.Compiler(add3, {"x": "encrypted", "y": "encrypted", "z": "encrypted"})
    result_eee = fhe_run_with_three_inputs(compiler_eee, inputset3, x, y, z)
    assert result_eee == add3(x, y, z)
    print('check_eee')

    compiler_eec = fhe.Compiler(add3, {"x": "encrypted", "y": "encrypted", "z": "clear"})
    result_eec = fhe_run_with_three_inputs(compiler_eec, inputset3, x, y, z)
    assert result_eec == add3(x, y, z)
    print('check_eec')

    compiler_ece = fhe.Compiler(add3, {"x": "encrypted", "y": "clear", "z": "encrypted"})
    result_ece = fhe_run_with_three_inputs(compiler_ece, inputset3, x, y, z)
    assert result_ece == add3(x, y, z)
    print('check_ece')

    compiler_cee = fhe.Compiler(add3, {"x": "clear", "y": "encrypted", "z": "encrypted"})
    result_cee = fhe_run_with_three_inputs(compiler_cee, inputset3, x, y, z)
    assert result_cee == add3(x, y, z)
    print('check_cee')

    compiler_ecc = fhe.Compiler(add3, {"x": "encrypted", "y": "clear", "z": "clear"})
    result_ecc = fhe_run_with_three_inputs(compiler_ecc, inputset3, x, y, z)
    assert result_ecc == add3(x, y, z)
    print('check_ecc')

    compiler_cec = fhe.Compiler(add3, {"x": "clear", "y": "encrypted", "z": "clear"})
    result_cec = fhe_run_with_three_inputs(compiler_cec, inputset3, x, y, z)
    assert result_cec == add3(x, y, z)
    print('check_cec')

    # # this should pass in principle but it actually fails, likely because first x+y is done which are both clear. 
    # compiler_cce = fhe.Compiler(add3, {"x": "clear", "y": "clear", "z": "encrypted"})
    # result_cce = fhe_run_with_three_inputs(compiler_cce, inputset3, x, y, z)
    # assert result_cce == add3(x, y, z)
    # print('check_cee')

def test_client_server_add():
    compiler = fhe.Compiler(add, {"x": "encrypted", "y": "encrypted"})
    result = fhe_run_with_two_inputs_client_server(compiler, inputset2, x, y)
    assert result == add(x, y)
    print('check')

def test_pbs():
    ipdb.set_trace()
    compiler = fhe.Compiler(mult, {"x": "encrypted", "y": "encrypted"})
    result = fhe_run_with_two_inputs(compiler, inputset2, x, y)
    assert result == mult(x, y)
    print('check')

def test_mult():
    compiler = fhe.Compiler(mult, {"x": "encrypted", "y": "encrypted"})
    result = fhe_run_with_two_inputs(compiler, inputset2, x, y)
    assert result == mult(x, y)
    print('check')

    compiler2 = fhe.Compiler(mult, {"x": "clear", "y": "encrypted"})
    result2 = fhe_run_with_two_inputs(compiler2, inputset2, x, y)
    assert result2 == mult(x, y)
    print('check2')

    compiler3 = fhe.Compiler(mult, {"x": "encrypted", "y": "clear"})
    result3 = fhe_run_with_two_inputs(compiler3, inputset2, x, y)
    assert result3 == mult(x, y)
    print('check3')

    # # this should fail when compiler.compile(...) is called inside fhe_run_with_two_inputs 
    # # because at least one of the inputs needs to be encrypted.
    # compiler4 = fhe.Compiler(add, {"x": "clear", "y": "clear"})
    # print('check4')
    # result4 = fhe_run_with_two_inputs(compiler4, x, y)
    # assert result4 == add(x, y)
    # print('check4.1')

def test_polynomial():
    x = 2
    a_0 = 6
    a_1 = 3
    a_2 = 4
    a_3 = 5

    compiler_1 = fhe.Compiler(polynomial_degree_1, {"x": "encrypted", "a_0": "clear", "a_1": "clear"})
    result_1 = fhe_run_with_three_inputs(compiler_1, inputset3, x, a_0, a_1)
    assert result_1 == polynomial_degree_1(x, a_0, a_1)
    print('check_1')

    compiler_2 = fhe.Compiler(polynomial_degree_2, {"x": "encrypted", "a_0": "clear", "a_1": "clear", "a_2": "clear"})
    result_2 = fhe_run_with_four_inputs(compiler_2, inputset4, x, a_0, a_1, a_2)
    assert result_2 == polynomial_degree_2(x, a_0, a_1, a_2)
    print('check_2')

    compiler_3 = fhe.Compiler(polynomial_degree_3, {"x": "encrypted", "a_0": "clear", "a_1": "clear", "a_2": "clear", "a_3": "clear"})
    result_3 = fhe_run_with_five_inputs(compiler_3, inputset5, x, a_0, a_1, a_2, a_3)
    assert result_3 == polynomial_degree_3(x, a_0, a_1, a_2, a_3)
    print('check_3')

def test_client_server_polynomial():
    x = 2
    a_0 = 6
    a_1 = 3
    a_2 = 4
    a_3 = 5

    compiler_1 = fhe.Compiler(polynomial_degree_1, {"x": "encrypted", "a_0": "clear", "a_1": "clear"})
    result_1 = fhe_run_with_three_inputs_client_server(compiler_1, inputset3, x, a_0, a_1)
    assert result_1 == polynomial_degree_1(x, a_0, a_1)
    print('check_1')
# test_encrypt_trace()
# test_add_once()
# test_add()
test_pbs()
# test_mult()
# test_polynomial()
# test_client_server_add()
# test_client_server_polynomial()

# # create tracer object
# # tracer = trace.Trace(count=1, trace=1, countfuncs=1)
# tracer = trace.Trace(count=1, trace=1, countcallers=1)
# #run the command using tracer
# tracer.runfunc(test_encrypt_trace)
# # make a report, placing output in the current directory
# r = tracer.results()
# r.write_results(show_missing=True, coverdir=".")