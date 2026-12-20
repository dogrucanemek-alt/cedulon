export function checkSlhKeySeparation(input: {
  runKeys: Array<{ algorithm: string; publicKey: Uint8Array }>;
  vectorKeys: Array<{ algorithm: string; publicKey: Uint8Array }>;
  uses: Array<{
    algorithm: string;
    path: "hedged" | "deterministic";
    role: "run" | "vector";
    publicKey: Uint8Array;
  }>;
}): void;
