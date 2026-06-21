// The release service signs the final image with the vendor's P-256 private key.
export function signFirmware(
  signingKey: CryptoKey,
  image: ArrayBuffer,
): Promise<ArrayBuffer> {
  return crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    signingKey,
    image,
  );
}

// The updater trusts a pinned P-256 vendor key and a raw ECDSA signature.
export async function verifyFirmware(
  vendorKey: CryptoKey,
  image: ArrayBuffer,
  signature: ArrayBuffer,
): Promise<void> {
  const valid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    vendorKey,
    signature,
    image,
  );
  if (!valid) {
    throw new Error("Firmware signature verification failed");
  }
}
