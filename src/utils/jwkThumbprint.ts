import crypto from 'crypto';

// https://www.rfc-editor.org/rfc/rfc7638#section-3.2
// Only the required members of each key type take part in the thumbprint
const requiredMembers:{[kty:string]:string[]} = {
    'EC': ['crv', 'kty', 'x', 'y'],
    'OKP': ['crv', 'kty', 'x'], // RFC 8037, section 2
    'RSA': ['e', 'kty', 'n'],
    'oct': ['k', 'kty']
};

// returns the base64url encoded SHA-256 JWK thumbprint, or null if the JWK is not usable
export function jwkThumbprint(jwk:any): string|null
{
    if (!jwk || typeof(jwk) != 'object' || !requiredMembers[jwk.kty]) {
        return null;
    }
    const members = requiredMembers[jwk.kty];
    const canonical:{[x:string]:string} = {};
    // members are listed in lexicographic order, so JSON.stringify keeps that order
    for (const member of members) {
        if (typeof(jwk[member]) != 'string') {
            return null;
        }
        canonical[member] = jwk[member];
    }
    return crypto.createHash('sha256').update(JSON.stringify(canonical), 'utf8').digest('base64url');
}
