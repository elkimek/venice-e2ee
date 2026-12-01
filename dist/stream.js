import { decryptChunk } from './crypto.js';
/**
 * Parse an SSE stream from Venice's chat completions endpoint and yield
 * decrypted text chunks. Each SSE event contains a JSON object with
 * `choices[0].delta.content` holding an encrypted hex string (or plaintext
 * for whitespace tokens).
 *
 * A malformed event or a stream that ends without `data: [DONE]` throws, so a
 * visibly truncated response is not mistaken for a complete one. An in-band
 * `data: {"error": ...}` event throws a {@link VeniceStreamError} carrying the
 * error Venice reported. This does not detect whole events dropped, reordered
 * or replayed by a relay.
 *
 * Usage:
 *   const response = await fetch(url, { ... });
 *   for await (const text of decryptSSEStream(response.body, session.privateKey)) {
 *     process.stdout.write(text);
 *   }
 */
/**
 * An error Venice reported inside a stream that had already started, as a
 * `data: {"error": {...}}` event — for example `stream_inactivity_timeout` once
 * the upstream model stops producing tokens. The HTTP status is 200 by then, so
 * this event is the only signal that the response did not complete.
 *
 * The fields are Venice's own plaintext error metadata, not model output.
 */
export class VeniceStreamError extends Error {
    /** Venice's error code, e.g. `stream_inactivity_timeout`, when provided. */
    code;
    /** Venice's error type, e.g. `api_error`, when provided. */
    type;
    /** The `error` value exactly as received. */
    error;
    constructor(error) {
        const obj = error && typeof error === 'object' ? error : {};
        const message = typeof obj.message === 'string' && obj.message
            ? obj.message
            : typeof error === 'string' && error
                ? error
                : 'unknown error';
        super(`Venice stream reported an error: ${message}`);
        this.name = 'VeniceStreamError';
        this.code =
            typeof obj.code === 'string' || typeof obj.code === 'number' ? obj.code : null;
        this.type = typeof obj.type === 'string' ? obj.type : null;
        this.error = error;
    }
}
const MAX_LINE_BUFFER_CHARS = 16 * 1024 * 1024; // 16 MiB cap on an unterminated SSE line
export async function* decryptSSEStream(body, privateKey, allowPlaintextResponses = false) {
    const reader = body.getReader();
    const decoder = new TextDecoder();
    // Snapshot the private key so an external session refresh/zeroization cannot
    // break an active stream mid-flight; zeroize this copy in finally.
    const streamKey = new Uint8Array(privateKey);
    let buffer = '';
    let streamDone = false;
    try {
        while (true) {
            const { done, value } = await reader.read();
            if (done)
                streamDone = true;
            buffer += done ? decoder.decode() : decoder.decode(value, { stream: true });
            if (buffer.length > MAX_LINE_BUFFER_CHARS) {
                throw new Error('Venice stream exceeded maximum SSE line buffer size');
            }
            const lines = buffer.split('\n');
            // At EOF the remainder is the final line, not the start of a later one.
            buffer = done ? '' : lines.pop();
            for (const line of lines) {
                if (!line.startsWith('data:'))
                    continue;
                // Per the SSE spec, a single space after `data:` is optional.
                const rawPayload = line.startsWith('data: ') ? line.slice(6) : line.slice(5);
                const data = rawPayload.trim();
                if (data === '[DONE]')
                    return;
                let parsed;
                try {
                    parsed = JSON.parse(data);
                }
                catch {
                    throw new Error('Venice stream contained a malformed event; the response is incomplete');
                }
                if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
                    throw new Error('Venice stream contained a malformed event; the response is incomplete');
                }
                const event = parsed;
                // Venice reports failures after the 200 status as an in-band event. Skipping
                // it made a failed response indistinguishable from an empty one until EOF.
                if (event.error !== undefined && event.error !== null) {
                    throw new VeniceStreamError(event.error);
                }
                const content = event.choices?.[0]?.delta?.content;
                if (content === undefined || content === null)
                    continue;
                try {
                    yield await decryptChunk(streamKey, content, allowPlaintextResponses);
                }
                catch (e) {
                    if ((e instanceof DOMException || e instanceof Error) && e.name === 'OperationError') {
                        throw new Error('E2EE decryption failed — session may be stale. Clear the session and retry.', { cause: e });
                    }
                    throw e;
                }
            }
            if (done)
                break;
        }
        throw new Error('Venice stream ended without [DONE]; the response is truncated');
    }
    finally {
        streamKey.fill(0);
        if (!streamDone) {
            await reader.cancel().catch(() => { });
        }
        reader.releaseLock();
    }
}
//# sourceMappingURL=stream.js.map