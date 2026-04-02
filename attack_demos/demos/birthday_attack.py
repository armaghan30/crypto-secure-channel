
import os
import hashlib
import math
import time


def truncated_hash(data, num_bits):
   
    full_hash = hashlib.sha256(data).digest()

    num_bytes = (num_bits + 7) // 8
    truncated = full_hash[:num_bytes]

    # mask off extra bits in the last byte if num_bits isn't a multiple of 8
    if num_bits % 8 != 0:
        mask = (0xFF << (8 - (num_bits % 8))) & 0xFF
        truncated = truncated[:-1] + bytes([truncated[-1] & mask])

    return truncated


def run_birthday_attack(hash_bits=16, max_attempts=1_000_000):
    
    seen = {}  # hash_value -> original_input
    attempts = 0
    start_time = time.time()

    # theoretical expected attempts based on birthday paradox
    # E[attempts] ≈ sqrt(π/2 * 2^n) ≈ 1.25 * 2^(n/2)
    theoretical = math.sqrt(math.pi / 2 * (2 ** hash_bits))

    while attempts < max_attempts:
        # random input
        data = os.urandom(8)
        h = truncated_hash(data, hash_bits)
        attempts += 1

        if h in seen:
            elapsed = time.time() - start_time
            # found a collision
            return {
                "collision_found": True,
                "input_1": seen[h].hex(),
                "input_2": data.hex(),
                "hash_value": h.hex(),
                "hash_bits": hash_bits,
                "attempts": attempts,
                "theoretical_expected": int(theoretical),
                "time_seconds": round(elapsed, 4),
                "ratio": round(attempts / theoretical, 2),
            }

        seen[h] = data

    elapsed = time.time() - start_time
    return {
        "collision_found": False,
        "hash_bits": hash_bits,
        "attempts": attempts,
        "theoretical_expected": int(theoretical),
        "time_seconds": round(elapsed, 4),
        "message": f"No collision found in {max_attempts} attempts (unlikely for {hash_bits}-bit hash)"
    }


def run_multiple_trials(hash_bits=16, num_trials=10):
    
    results = []
    for i in range(num_trials):
        result = run_birthday_attack(hash_bits=hash_bits)
        results.append(result)

    attempts_list = [r["attempts"] for r in results if r["collision_found"]]
    if not attempts_list:
        return {"trials": results, "stats": None}

    avg_attempts = sum(attempts_list) / len(attempts_list)
    theoretical = math.sqrt(math.pi / 2 * (2 ** hash_bits))

    return {
        "trials": results,
        "stats": {
            "hash_bits": hash_bits,
            "num_trials": num_trials,
            "successful_trials": len(attempts_list),
            "avg_attempts": int(avg_attempts),
            "min_attempts": min(attempts_list),
            "max_attempts": max(attempts_list),
            "theoretical_expected": int(theoretical),
            "ratio_avg_to_theoretical": round(avg_attempts / theoretical, 2),
        }
    }


def compare_hash_sizes():
    
    results = []
    for bits in [8, 12, 16, 20, 24]:
        trial = run_birthday_attack(hash_bits=bits)
        results.append(trial)
    return results


if __name__ == "__main__":
    print("Birthday Attack Demo - Finding Collisions in Truncated Hashes")
    print("=" * 60)

    # single attack
    print("\n[1] Single collision search (16-bit truncated SHA-256):")
    result = run_birthday_attack(hash_bits=16)
    if result["collision_found"]:
        print(f"  Collision found after {result['attempts']} attempts!")
        print(f"  Input 1: {result['input_1']}")
        print(f"  Input 2: {result['input_2']}")
        print(f"  Hash:    {result['hash_value']}")
        print(f"  Theoretical expectation: ~{result['theoretical_expected']} attempts")
        print(f"  Ratio (actual/expected): {result['ratio']}")

    # multiple trials
    print(f"\n[2] Running 10 trials to show statistical distribution:")
    multi = run_multiple_trials(hash_bits=16, num_trials=10)
    if multi["stats"]:
        s = multi["stats"]
        print(f"  Average attempts: {s['avg_attempts']}")
        print(f"  Range: {s['min_attempts']} to {s['max_attempts']}")
        print(f"  Theoretical: ~{s['theoretical_expected']}")

    # compare sizes
    print(f"\n[3] Comparing different hash sizes:")
    print(f"  {'Bits':>6} | {'Attempts':>10} | {'Expected':>10} | {'Time':>8}")
    print(f"  {'-'*6}-+-{'-'*10}-+-{'-'*10}-+-{'-'*8}")
    for r in compare_hash_sizes():
        if r["collision_found"]:
            print(f"  {r['hash_bits']:>6} | {r['attempts']:>10} | {r['theoretical_expected']:>10} | {r['time_seconds']:>7}s")

    print(f"\n[Note] Full SHA-256 (256 bits) would need ~2^128 = approx 3.4 x 10^38 attempts.")
    print(f"At 1 billion hashes/sec, that's ~10^22 years. Not happening.")
