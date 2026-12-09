import { describe, expect, it } from "vitest";

import { login, signup } from "../account";
import { api } from "../api";
import { deleteFile, downloadFile, shareFile, uploadFile } from "../files";

const enabled = import.meta.env.VITE_E2E === "1";

describe.skipIf(!enabled)("live signup, share, and decrypt", () => {
  it("recovers keys on login, shares a file, and decrypts it", async () => {
    const stamp = Date.now().toString(36);
    const aliceEmail = `alice-${stamp}@example.com`;
    const bobEmail = `bob-${stamp}@example.com`;
    const password = "correct horse battery";
    const plaintext = "sealed by coffer\n";

    await signup(aliceEmail, password);
    const alice = await login(aliceEmail, password);
    const file = new File([plaintext], "note.txt", { type: "text/plain" });
    await uploadFile(alice, file);
    const listed = await api.listFiles(alice.token);
    const stored = listed.mine[0];
    expect(stored?.filename).toBe("note.txt");
    if (!stored) throw new Error("upload did not appear");

    const bob = await signup(bobEmail, password);
    await shareFile(alice, stored.id, bobEmail);
    const recoveredBob = await login(bobEmail, password);
    expect(recoveredBob.userId).toBe(bob.userId);

    const outcome = await downloadFile(recoveredBob, stored.id);
    expect(outcome.verification).toBe("verified");
    expect(outcome.message).toContain(aliceEmail);
    expect(new TextDecoder().decode(outcome.plaintext ?? new Uint8Array())).toBe(plaintext);

    await deleteFile(alice, stored.id);
    await expect(downloadFile(recoveredBob, stored.id)).rejects.toThrow(/not found/i);
  }, 120_000);
});
