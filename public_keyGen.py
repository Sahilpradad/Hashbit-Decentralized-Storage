from eth_keys import keys

# 1. Paste the Private Key from Ganache here (Account 2 / The Guide)
ganache_private_key = "0x9fcf580981beea4a87c57a59448de03b7f0d3ee2f66649060f377fb550c326db"

# 2. Clean the string and convert to bytes
priv_bytes = bytes.fromhex(ganache_private_key.removeprefix("0x"))

# 3. Mathematically derive the Public Key
pub_key = keys.PrivateKey(priv_bytes).public_key

# 4. Format it exactly how ECIES and Hasherit expects it (starts with '04')
uncompressed_pub_key = "04" + pub_key.to_hex().removeprefix("0x")

print("\n--- KEY EXTRACTOR ---")
print(f"Address:    {pub_key.to_checksum_address()}")
print(f"Public Key: {uncompressed_pub_key}")
print("---------------------\n")