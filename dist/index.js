import { generateKeypair, deriveAESKey, encryptMessage, decryptChunk, toHex, } from './crypto.js';
import { decryptSSEStream } from './stream.js';
import { flattenMessageContent } from './tools.js';
import { stripTrailingSlashes } from './url.js';
import { verifyAttestation, } from './attestation.js';
const DEFAULT_BASE_URL = 'https://api.venice.ai';
const DEFAULT_SESSION_TTL = 30 * 60 * 1000; // 30 minutes
export function createVeniceE2EE(options) {
    const { apiKey, baseUrl = DEFAULT_BASE_URL, sessionTTL = DEFAULT_SESSION_TTL, verifyAttestation: shouldVerify = true, dcapVerifier, requireDcap = false, gpuVerifier, requireGpu = false, expectedMeasurements, allowPlaintextResponses = false, } = options;
    if (!shouldVerify && (requireDcap || requireGpu || expectedMeasurements)) {
        throw new Error('Attestation policy cannot be required when verifyAttestation is false');
    }
    const normalizedBaseUrl = stripTrailingSlashes(baseUrl);
    let _session = null;
    let _pendingSession = null;
    let _pendingModelId = null;
    let _sessionGeneration = 0;
    function assertActivePrivateKey(privateKey) {
        if (privateKey.length !== 32 || privateKey.every((byte) => byte === 0)) {
            throw new Error('E2EE session has been cleared — create a new session and retry.');
        }
    }
    async function fetchAttestation(modelId) {
        const nonceBytes = crypto.getRandomValues(new Uint8Array(32));
        const nonce = toHex(nonceBytes);
        const url = `${normalizedBaseUrl}/api/v1/tee/attestation?model=${encodeURIComponent(modelId)}&nonce=${nonce}`;
        const res = await fetch(url, {
            headers: { Authorization: `Bearer ${apiKey}` },
        });
        if (!res.ok)
            throw new Error(`TEE attestation failed (${res.status})`);
        const response = await res.json();
        return { response, nonceBytes };
    }
    async function createSession(modelId) {
        if (_session &&
            _session.modelId === modelId &&
            Date.now() - _session.created < sessionTTL) {
            return _session;
        }
        // Deduplicate concurrent calls only when they target the same model.
        if (_pendingSession && _pendingModelId === modelId)
            return _pendingSession;
        const generation = ++_sessionGeneration;
        const pending = _createSessionInner(modelId, generation);
        _pendingSession = pending;
        _pendingModelId = modelId;
        try {
            return await pending;
        }
        finally {
            if (_pendingSession === pending) {
                _pendingSession = null;
                _pendingModelId = null;
            }
        }
    }
    async function _createSessionInner(modelId, generation) {
        const keypair = generateKeypair();
        try {
            const { response, nonceBytes } = await fetchAttestation(modelId);
            const modelPubKeyHex = response.signing_key || response.signing_public_key;
            if (!modelPubKeyHex) {
                throw new Error('No signing key in attestation response');
            }
            // Verify attestation if enabled
            let attestation;
            if (shouldVerify) {
                attestation = await verifyAttestation(response, nonceBytes, {
                    dcapVerifier,
                    requireDcap,
                    gpuVerifier,
                    requireGpu,
                    expectedMeasurements,
                    expectedModelId: modelId,
                });
                if (attestation.errors.length > 0) {
                    throw new Error(`TEE attestation verification failed:\n  - ${attestation.errors.join('\n  - ')}`);
                }
            }
            const aesKey = await deriveAESKey(keypair.privateKey, modelPubKeyHex);
            const session = {
                ...keypair,
                modelPubKeyHex,
                aesKey,
                modelId,
                created: Date.now(),
                attestation,
            };
            // Only cache if no newer createSession or clearSession superseded this call.
            if (generation === _sessionGeneration) {
                // Zeroize old cached session private key before replacing.
                if (_session)
                    _session.privateKey.fill(0);
                _session = session;
            }
            return session;
        }
        catch (error) {
            keypair.privateKey.fill(0);
            throw error;
        }
    }
    async function encrypt(messages, session) {
        // Every role must be encrypted, assistant and tool included: the TEE rejects
        // a request with any plaintext message content ("E2EE decryption failed"),
        // so the whole conversation stays ciphertext end to end.
        const encryptedMessages = await Promise.all(messages.map(async ({ role, content, tool_call_id }) => {
            const encrypted = {
                role,
                content: await encryptMessage(session.aesKey, session.publicKey, flattenMessageContent(content)),
            };
            // Venice requires this opaque correlation ID on tool-role messages.
            if (role === 'tool' && tool_call_id !== undefined) {
                encrypted.tool_call_id = tool_call_id;
            }
            return encrypted;
        }));
        return {
            encryptedMessages,
            headers: {
                'X-Venice-TEE-Client-Pub-Key': session.pubKeyHex,
                'X-Venice-TEE-Model-Pub-Key': session.modelPubKeyHex,
                'X-Venice-TEE-Signing-Algo': 'ecdsa',
            },
            veniceParameters: { enable_e2ee: true },
        };
    }
    async function decrypt(hexChunk, session) {
        assertActivePrivateKey(session.privateKey);
        return decryptChunk(session.privateKey, hexChunk, allowPlaintextResponses);
    }
    async function* decryptStream(body, session) {
        assertActivePrivateKey(session.privateKey);
        yield* decryptSSEStream(body, session.privateKey, allowPlaintextResponses);
    }
    /**
     * Fetch the signed receipt for a completion.
     *
     * `requestId` is Venice's completion `id`, not one a client made up. Pair the
     * result with {@link verifyReceipt} and the attestation from the same model to
     * prove the completion came from the attested enclave.
     */
    async function fetchResponseSignature(modelId, requestId) {
        const url = `${normalizedBaseUrl}/api/v1/tee/signature?model=${encodeURIComponent(modelId)}` +
            `&request_id=${encodeURIComponent(requestId)}`;
        const res = await fetch(url, { headers: { Authorization: `Bearer ${apiKey}` } });
        if (!res.ok) {
            const detail = await res.text().catch(() => '');
            throw new Error(`TEE signature fetch failed (${res.status}): ${detail.slice(0, 200)}`);
        }
        return res.json();
    }
    /**
     * Fetch the raw compatibility attestation response for a model.
     *
     * This response is not by itself a receipt trust anchor: Venice's legacy
     * quote binds the E2EE key and nonce, not the ACI workload-keyset digest.
     */
    async function attest(modelId) {
        const { response } = await fetchAttestation(modelId);
        return response;
    }
    function clearSession() {
        _sessionGeneration++;
        _pendingSession = null;
        _pendingModelId = null;
        if (_session) {
            _session.privateKey.fill(0);
            _session = null;
        }
    }
    return {
        createSession,
        attest,
        encrypt,
        decryptChunk: decrypt,
        decryptStream,
        fetchResponseSignature,
        clearSession,
    };
}
export function isE2EEModel(modelId) {
    return modelId.startsWith('e2ee-');
}
export { verifyAttestation, deriveEthAddress } from './attestation.js';
export { verifyReceipt, receiptSigningBytes, recoverReceiptSigner, jcsStringify, sha256Prefixed, BODY_BINDING_CHECKS, hashReceiptBody, computeWorkloadId, computeWorkloadKeysetDigest, } from './receipt.js';
export { ACI_ATTESTATION_PATH, ACI_KEYSET_ENDORSEMENT_PURPOSE, ACI_REPORT_DATA_PURPOSE, aciKeysetEndorsementPayload, aciReportData, aciReportDataStatement, establishAciTrustAnchor, fetchAciAttestation, generateAciNonce, verifyAciAttestation, verifyRelayedAciAttestation, } from './aci.js';
export { ACI_SESSIONS_PATH, computeAttestedSessionId, decodeSessionEvidence, fetchAttestedSession, verifyAttestedSession, } from './session.js';
export { generateKeypair, deriveAESKey, encryptMessage, decryptChunk, toHex, fromHex, } from './crypto.js';
export { decryptSSEStream, VeniceStreamError } from './stream.js';
export { buildToolSystemPrompt, renderToolMessages, parseToolCalls, generateToolCallId, flattenMessageContent, ToolCallStreamParser, TOOL_CALL_OPEN, TOOL_CALL_CLOSE, TOOL_RESPONSE_OPEN, TOOL_RESPONSE_CLOSE, } from './tools.js';
//# sourceMappingURL=index.js.map