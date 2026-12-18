import Debug from 'debug';
const debug = Debug('verifier:identifier');

import { Factory, CryptoKey } from '@muisit/cryptokey';
import { resolveCid } from './resolveCid';

/**
 * Resolve an issuer identifier to its public key. The identifier is expected to be a did. If it
 * cannot be resolved as such, a https URL is tried as a Controlled Identifier.
 * Returns null if the key cannot be resolved.
 */
export async function resolveIdentifier(identifier:string|undefined|null, keyRef?:string):Promise<CryptoKey|null>
{
    if (!identifier || typeof identifier !== 'string') {
        return null;
    }

    try {
        const key = await Factory.resolve(identifier);
        if (key) {
            return key;
        }
    }
    catch (e) {
        debug('could not resolve as did', identifier, e);
    }

    if (/^https?:\/\//i.test(identifier)) {
        try {
            return await resolveCid(identifier, keyRef);
        }
        catch (e) {
            debug('could not resolve as controlled identifier', identifier, e);
        }
    }
    return null;
}

// split a kid into the identifier and the key reference (fragment)
export function splitKid(kid:any):{id:string, keyRef?:string}
{
    if (typeof kid !== 'string') {
        return { id: '' };
    }
    const trimmed = kid.trim();
    const hash = trimmed.indexOf('#');
    if (hash < 0) {
        return { id: trimmed };
    }
    return { id: trimmed.substring(0, hash), keyRef: trimmed.substring(hash + 1) || undefined };
}
