

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import streamlit as st
import time

from attack_demos.demos.ecb_penguin import run_ecb_penguin_demo
from attack_demos.demos.padding_oracle import run_padding_oracle_demo
from attack_demos.demos.birthday_attack import (
    run_birthday_attack,
    run_multiple_trials,
    compare_hash_sizes,
)


st.set_page_config(
    page_title="Crypto Attack Demos",
    page_icon="🔐",
    layout="wide"
)

st.title("Cryptographic Attack Demonstrations")
st.markdown(
    "Demos showing common crypto implementation mistakes and why they're "
    "exploitable. Each one has a vulnerable version and a secure version."
)

tab1, tab2, tab3 = st.tabs([
    "ECB Penguin Attack",
    "Padding Oracle Attack",
    "Birthday Attack (Hash Collisions)"
])


# ── TAB 1: ECB PENGUIN ──

with tab1:
    st.header("ECB vs CBC — Pattern Leakage")

    st.markdown("""
    ECB mode encrypts each 16-byte block on its own. Same plaintext block =
    same ciphertext block, every time. So if there are patterns in your data
    (like repeated colours in an image), they survive encryption.

    CBC mode XORs each block with the previous ciphertext block first,
    so even identical plaintext blocks give different outputs.
    """)

    col1, col2 = st.columns(2)

    with col1:
        st.subheader("ECB (vulnerable)")
        st.code("""
    For each block B[i]:
        C[i] = AES_Encrypt(Key, B[i])

    if B[i] == B[j] then C[i] == C[j]
    patterns leak through
        """, language="text")

    with col2:
        st.subheader("CBC (secure)")
        st.code("""
    C[0] = AES_Encrypt(Key, B[0] XOR IV)
    For each block B[i] (i > 0):
        C[i] = AES_Encrypt(Key, B[i] XOR C[i-1])

    each block depends on all previous ones
    identical blocks -> different ciphertext
        """, language="text")

    if st.button("Run ECB Penguin Demo", key="ecb_run"):
        with st.spinner("Encrypting image in both modes..."):
            results = run_ecb_penguin_demo()

        col_a, col_b, col_c = st.columns(3)

        with col_a:
            st.subheader("Original")
            st.image(results["original_img"], caption="Clear coloured blocks and patterns")

        with col_b:
            st.subheader("ECB Encrypted")
            st.image(results["ecb_img"], caption="Patterns still visible")
            st.error("Block structure preserved — you can still make out the shapes")

        with col_c:
            st.subheader("CBC Encrypted")
            st.image(results["cbc_img"], caption="Looks like noise")
            st.success("No visible patterns — proper encryption")

        st.markdown("""
        ---
        **Bottom line:** don't use ECB. Use CBC, CTR, or ideally an authenticated
        mode like GCM (which is what the secure chat uses).
        """)


# ── TAB 2: PADDING ORACLE ──

with tab2:
    st.header("Padding Oracle Attack")

    st.markdown("""
    If a server using CBC mode tells you whether the padding was valid after
    decryption, that's enough to recover the entire plaintext without the key.

    The attacker tweaks ciphertext bytes and sends them to the server. Based on
    which ones get "valid padding" vs "invalid padding" responses, they can
    work out the plaintext one byte at a time using the XOR properties of CBC.

    This is the same class of vulnerability behind POODLE (2014) and Lucky13 (2013).
    """)

    col1, col2 = st.columns(2)

    with col1:
        st.subheader("Vulnerable: CBC + padding check")
        st.code("""
    def decrypt_and_check(ciphertext):
        plaintext = AES_CBC_Decrypt(key, ciphertext)
        if has_valid_padding(plaintext):
            return "OK"            # leaks info
        else:
            return "PADDING ERROR" # attacker uses this
        """, language="python")

    with col2:
        st.subheader("Secure: AES-GCM")
        st.code("""
    def decrypt_authenticated(ciphertext, tag):
        try:
            plaintext = AES_GCM_Decrypt(key, ciphertext, tag)
            return plaintext
        except AuthenticationError:
            return "REJECTED"
        # no padding involved, any tampering breaks the tag
        """, language="python")

    user_plaintext = st.text_input(
        "Message to encrypt and attack:",
        value="This is a secret message!",
        key="padding_input"
    )

    if st.button("Run Padding Oracle Attack", key="padding_run"):
        with st.spinner("Running attack — takes a few seconds..."):
            start = time.time()
            result = run_padding_oracle_demo(user_plaintext)
            elapsed = time.time() - start

        st.subheader("Results")

        col_a, col_b = st.columns(2)
        with col_a:
            st.metric("Original", result["original_plaintext"])
            st.metric("Recovered", result["recovered_plaintext"])
        with col_b:
            st.metric("Oracle Queries", result["total_oracle_queries"])
            st.metric("Time", f"{elapsed:.2f}s")

        if result["attack_succeeded"]:
            st.error("Full plaintext recovered without the key")
        else:
            st.warning("Partial recovery — some bytes corrupted")

        with st.expander("Byte-by-byte recovery log"):
            for step in result["attack_steps"]:
                if "error" in step:
                    st.write(f"  Block {step['block']}, Byte {step['byte']}: failed")
                else:
                    st.write(
                        f"  Block {step['block']}, Byte {step['byte']}: "
                        f"'{step['recovered_byte']}' ({step['queries']} queries)"
                    )

        st.markdown("---")
        st.subheader("Secure Version (AES-GCM)")
        st.success(f"Decrypted correctly: {result['secure_decrypted'] == result['original_plaintext']}")
        st.success(f"Tamper detected: {result['secure_tamper_blocked']}")

        st.markdown("""
        **Bottom line:** use authenticated encryption (AES-GCM, ChaCha20-Poly1305).
        Don't leak padding errors.
        """)


# ── TAB 3: BIRTHDAY ATTACK ──

with tab3:
    st.header("Birthday Attack — Hash Collisions")

    st.markdown("""
    Birthday paradox: 23 people in a room and there's a >50% chance two share
    a birthday. Same thing with hashes — for an n-bit output, you only need
    about 2^(n/2) inputs to find a collision. Way less than the 2^n you'd expect.

    A 32-bit hash only needs ~65k inputs for a collision. That's nothing.
    This is why real systems use SHA-256 (128-bit collision resistance) or better.
    """)

    st.subheader("Find a Collision")

    hash_bits = st.slider(
        "Hash output size (bits):",
        min_value=8,
        max_value=32,
        value=16,
        step=4,
        key="birthday_bits"
    )

    theoretical = int((3.14159 / 2 * (2 ** hash_bits)) ** 0.5)
    st.info(f"Expected attempts (birthday bound): ~{theoretical:,}")

    if st.button("Find a Collision", key="birthday_run"):
        with st.spinner(f"Searching in {hash_bits}-bit truncated SHA-256..."):
            result = run_birthday_attack(hash_bits=hash_bits)

        if result["collision_found"]:
            st.error("Collision found!")
            col_a, col_b = st.columns(2)
            with col_a:
                st.metric("Input 1", result["input_1"])
                st.metric("Input 2", result["input_2"])
            with col_b:
                st.metric("Matching Hash", result["hash_value"])
                st.metric("Attempts", f"{result['attempts']:,}")

            st.write(f"Expected ~{result['theoretical_expected']:,} | "
                     f"Got {result['attempts']:,} | "
                     f"Ratio: {result['ratio']}x")
        else:
            st.warning(f"No collision in {result['attempts']:,} attempts")

    st.markdown("---")
    st.subheader("Multiple Trials")

    num_trials = st.slider("Number of trials:", 5, 50, 10, key="birthday_trials")

    if st.button("Run Trials", key="birthday_multi"):
        with st.spinner(f"Running {num_trials} trials..."):
            multi = run_multiple_trials(hash_bits=hash_bits, num_trials=num_trials)

        if multi["stats"]:
            s = multi["stats"]
            col_a, col_b, col_c = st.columns(3)
            with col_a:
                st.metric("Avg Attempts", f"{s['avg_attempts']:,}")
            with col_b:
                st.metric("Expected", f"{s['theoretical_expected']:,}")
            with col_c:
                st.metric("Ratio", f"{s['ratio_avg_to_theoretical']}x")

            st.write(f"Range: {s['min_attempts']:,} — {s['max_attempts']:,}")
            st.write(f"Successful: {s['successful_trials']}/{s['num_trials']}")

            attempts_data = [r["attempts"] for r in multi["trials"] if r["collision_found"]]
            if attempts_data:
                st.bar_chart(attempts_data)

    st.markdown("---")
    st.subheader("Compare Hash Sizes")

    if st.button("Run Comparison", key="birthday_compare"):
        with st.spinner("Testing different sizes..."):
            comparisons = compare_hash_sizes()

        st.markdown("Each extra bit roughly doubles the work:")

        for r in comparisons:
            if r["collision_found"]:
                st.write(
                    f"**{r['hash_bits']} bits:** {r['attempts']:,} attempts "
                    f"(expected ~{r['theoretical_expected']:,}, {r['time_seconds']}s)"
                )

        st.markdown("""
        ---
        Full SHA-256 = 128-bit collision resistance = ~2^128 attempts needed.
        At a billion hashes/sec that's around 10^22 years. Not happening.
        """)


# footer
st.markdown("---")
st.caption("Secure Communication & Cryptography — TU252R")
