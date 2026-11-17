import { randomBytes } from 'crypto';
import { Verifier } from './Verifier';
import { VPResult } from './RP';

/**
 * Message codes that signal a successful step. Every other code that the verifier produces is an error
 * (see DESIGN_PRESENTATION_DURING_ISSUANCE.md, 4.3). The issuer holds the same list.
 */
export const ACCEPTED_MESSAGE_CODES = [
    'JWT_VERIFIED',
    'CREDENTIAL_OK',
    'STATUS_LIST_VALID',
    'NO_STATUS_LIST',
    'VCDM1.1',
    'VCDM2',
    'OIDFED_OK'
];

/**
 * Per-session state of a request that was created with presentation_during_issuance
 */
export interface PresentationDuringIssuanceState {
    // the redirect URI (without response_code) that the wallet may be sent to, redirect flow only
    redirectUri?: string;
    // generated when the response was accepted
    session?: string;
    responseCode?: string;
}

export function randomValue(): string {
    return randomBytes(32).toString('base64url');
}

/**
 * A response is accepted if it holds at least one credential and only has messages with an accepted code
 */
export function isAcceptedResult(result?: VPResult): boolean {
    if (!result) {
        return false;
    }
    if (!result.credentials || Object.keys(result.credentials).length == 0) {
        return false;
    }
    return !(result.messages ?? []).some((m) => !ACCEPTED_MESSAGE_CODES.includes(m.code));
}

/**
 * The redirect URI must be an absolute https URL without fragment, must not carry a response_code, and must match
 * (origin and path) an entry of the allow-list of the verifier.
 * Returns an error description, or null if the URI is acceptable.
 */
export function validateRedirectUri(verifier: Verifier, redirectUri: any): string | null {
    if (typeof redirectUri != 'string') {
        return 'redirectUri must be a string';
    }
    let url: URL;
    try {
        url = new URL(redirectUri);
    }
    catch {
        return 'redirectUri is not an absolute URL';
    }
    if (url.protocol != 'https:' || url.hash) {
        return 'redirectUri must be an https URL without fragment';
    }
    if (url.searchParams.has('response_code')) {
        return 'redirectUri must not contain a response_code';
    }
    const allowed = verifier.allowedRedirectUris.some((entry) => {
        try {
            const other = new URL(entry);
            return other.origin == url.origin && other.pathname == url.pathname;
        }
        catch {
            return false;
        }
    });
    return allowed ? null : 'redirectUri is not allowed for this verifier';
}

export function addResponseCode(redirectUri: string, responseCode: string): string {
    const url = new URL(redirectUri);
    url.searchParams.set('response_code', responseCode);
    return url.toString();
}
