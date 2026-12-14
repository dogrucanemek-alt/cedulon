import {
  openSealedDisclosure,
  sealDisclosure,
  verifyDisputeSealed,
  type OpenSealedDisclosureInput,
  type SealDisclosureInput,
  type SenderHistoryStore,
  type VerifyDisputeSealedOptions,
} from "@cedulon/disclosure-hpke";

export async function sealDisclosureExample(history: SenderHistoryStore, input: SealDisclosureInput) {
  const sealed = await sealDisclosure(history, input);
  if (!sealed.ok) return sealed;
  return sealed.sealed;
}

export async function openSealedDisclosureExample(input: OpenSealedDisclosureInput) {
  const opened = await openSealedDisclosure(input);
  if (!opened.ok) return opened;
  return opened.receipts;
}

export async function verifyDisputeSealedExample(
  input: Parameters<typeof verifyDisputeSealed>[0],
  sealed: readonly unknown[],
  options: VerifyDisputeSealedOptions,
) {
  const verified = await verifyDisputeSealed(input, sealed, options);
  if (!verified.ok) return verified;
  return verified.receipts;
}
