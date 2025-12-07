import csv
import numpy as np
import matplotlib.pyplot as plt

def main():
    timings_csv_file = "./timings.csv"
    inputs_csv_file = "./inputs.csv"
    testing_pair_csv_file = "./testing_pair.csv"

    with open(timings_csv_file, newline="") as f:
        reader = csv.reader(f, delimiter=",")
        timings = [int(element) for element in next(reader)]

    with open(testing_pair_csv_file, newline="") as f:
        reader = csv.reader(f, delimiter=",")
        testing_pair = [int(element) for element in next(reader)]

    with open(inputs_csv_file, newline="") as f:
        reader = csv.reader(f, delimiter=",")
        inputs = [int(element) for element in next(reader)]

    key = perform_timing_attack(inputs, timings, testing_pair)
    print(hex(key))

# helper functions

def bin64(x):
    """
    Return binary string representation of x (fixed size 64)
    """
    count = 64
    return "".join(map(lambda y: str((x >> y) & 1), range(count - 1, -1, -1)))

def hex64(x):
    """
    Return hex string representation of x (fixed size 64)
    """
    count = 64
    return [
        "%02X" % (x >> count - (8 * (i + 1)) & 0x00000000000000FF)
        for i in range(count // 8)
    ]

def testBit(val, offset):
    """
    Test whether bit at position offset is set or not
    Returns: 1 if it is set, 0 otherwise
    """
    if (val & (1 << offset)) != 0:
        return True
    else:
        return False


def testPair(testing_pair, d, n):
    """
    Test whether the provided secret key d is correct or not
    Returns: 1 if it is correct, 0 otherwise
    """
    y = testing_pair[0]
    S = testing_pair[1]

    S1 = int(pow(y, d, n))

    if S == S1:
        return True
    else:
        return False


def extEuclideanAlg(a, b):
    """
    Extended Euclidean algorithm
    """
    if b == 0:
        return 1, 0, a
    else:
        x, y, gcd = extEuclideanAlg(b, a % b)
        return y, x - y * (a // b), gcd


def modInvEuclid(a, n):
    """
    Computes the modular multiplicative inverse using
    the extended Euclidean algorithm
    Returns: multiplicative inverse of a modulo n
    """
    x, y, gcd = extEuclideanAlg(a, n)
    if gcd == 1:
        return x % n
    else:
        return None


def correlation(x, y):
    """Returns Correlation Coefficient between x and y."""
    return np.corrcoef(x, y)[0][1]

def MontgomeryMul(a, b, n, n1, z, k):
    """
    Montgomery Multiplication
    """
    c = a * b
    d = (c * n1) & (z - 1)  # (c * n1) % z
    e = c + n * d
    f = e >> k  # f = e // z
    if f >= n:
        f = f - n # reduction step
    return f


def MontgomeryExp(y, d, z2, n, n1, z, k):
    """
    Left-to-right Square & Multiply using Montgomery Multiplication
    """
    y = MontgomeryMul(y, z2, n, n1, z, k) # Convert y to Montgomery form
    x = z # x = 1 in Montgomery form (x = 1 * z2 % n)
    for i in bin(d)[2:]:  # right to left: bin(d)[:1:-1]:
        x = MontgomeryMul(x, x, n, n1, z, k) # SQUARE x * x
        if int(i) == 1:
            x = MontgomeryMul(x, y, n, n1, z, k) # MULTIPLY by y if bit is set
    x = MontgomeryMul(x, 1, n, n1, z, k) # Final multiplication to convert back to normal form
    return x


def RSA_Decrypt(y, d, n):
    k = n.bit_length()
    z = 1 << k
    z2 = (z * z) % n  # z2 = pow(z,2,n)
    n1 = modInvEuclid(-n, z)
    return MontgomeryExp(y, d, z2, n, n1, z, k)  # pow(y, d, n)



def reduction_check(inputs, d, next_bit, z2, n, n1, z, k):
    x = z
    for i in bin(d)[2:]:
        x = MontgomeryMul(x, x, n, n1, z, k) # square
        if int(i) == 1:
            x = MontgomeryMul(x, inputs, n, n1, z, k)
    x = MontgomeryMul(x, x, n, n1, z, k)  # Final square
    if next_bit == 1:
        x = MontgomeryMul(x, inputs, n, n1, z, k) # Final multiply if next bit is 1
    # check if reduction happens in next square step
    c = x * x
    d2 = (c * n1) & (z - 1)  # (c * n1) % z
    e = c + n * d2
    f = e >> k  # f = e // z
    if f >= n:
        # reduction
        return True
    return False  # no reduction happens


# attack

def perform_timing_attack(inputs,timings, testing_pair):
    """
    Timing attack
    Returns: Secret key d
    """
    # Settings
    n = 0xB935E2B84B83E9EB  # modulus
    k = 64

    # Precalculations
    z = 1 << k
    n1 = modInvEuclid(-n, z)
    z2 = pow(z, 2, n)

    # Transform inputs into z-space
    inputs = [MontgomeryMul(inputs[j], z2, n, n1, z, k) for j in range(len(inputs))]

    # key, erstes bit ist immer 1
    d = 1

    #plt.plot(timings)
    #plt.show()

    # TODO: attack
    
    #corr0 = []
    #corr1 = []
    for i in range(1, k):
        print(f"Guessing bit {i} of the key...")
        # Calculate the correlation for each bit position
        #correlation_coeff = {0: [], 1: []}
        #reduction_list = {0: [], 1: []}
        diff = {}
        for bit_guess in [0,1]:
            group0 = [] 
            group1 = []
            for j in range(len(inputs)):
                # Simulate Square & Multiply for known bits and for new bit and check if extra-reduction happens
                reduction_happens = reduction_check(inputs[j], d, bit_guess, z2, n, n1, z, k)
                if reduction_happens:
                        #reduction_list[bit_guess].append(1)
                        group1.append(timings[j])
                else:
                        #reduction_list[bit_guess].append(0)
                        group0.append(timings[j])
            
            mean_g0 = np.mean(group0)
            mean_g1 = np.mean(group1)
            diff[bit_guess] = mean_g1 - mean_g0
            
        #correlation_coeff[0] = correlation(timings, reduction_list[0])
        #corr0.append(correlation_coeff[0])
        #correlation_coeff[1] = correlation(timings, reduction_list[1]) 
        #corr1.append(correlation_coeff[1])
        #print(f"Correlation for bit 0: {correlation_coeff[0]}") 
        #print(f"Correlation for bit 1: {correlation_coeff[1]}")
        # Find the bit with the highest correlation
        #best_bit = 0 if correlation_coeff[0] > correlation_coeff[1] else 1
        
        best_bit = 0 if diff[0] > diff[1] else 1
        
        d = (d << 1) | best_bit
        print(f"Best guess for bit {i} is: {best_bit}")
        

        if testPair(testing_pair, d, n):            
            print(f"Found key: {hex64(d)}")
        else:
            print("Key not yet found.")
    # print("length corr0: ", len(corr0))
    # print("first 5 corr0: ", corr0[:5])
    # print("first 5 corr1: ", corr1[:5])
    # plt.plot(corr0, label='Guess bit 0', color='blue')
    # plt.plot(corr1, label='Guess bit 1', color='orange')
    # plt.xlabel('Bit Index')
    # plt.ylabel('Correlation Coefficient')
    # plt.show()
    
    # test
    print(testPair(testing_pair, d, n))

    return d


if __name__ == '__main__':
    main()