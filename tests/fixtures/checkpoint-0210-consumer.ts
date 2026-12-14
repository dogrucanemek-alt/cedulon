import { checkpointClaimsFor0210Verifier, type CheckpointClaims } from "@cedulon/checkpoint";

/**
 * A consumer written against the 0.22.0 declaration.
 * That declaration returns CheckpointClaims, so the view is stored as that type.
 */
export function claimsForReleasedVerifier(claims: CheckpointClaims): CheckpointClaims {
  const view: CheckpointClaims = checkpointClaimsFor0210Verifier(claims);
  return view;
}
