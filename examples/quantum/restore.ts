// A browser restores a snapshot after the recovery service unwraps its AES key.
export function decryptSnapshot(
  dataKey: CryptoKey,
  iv: ArrayBuffer,
  ciphertextAndTag: ArrayBuffer,
): Promise<ArrayBuffer> {
  return crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    dataKey,
    ciphertextAndTag,
  );
}
