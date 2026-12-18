import Debug from 'debug';
const debug = Debug('verifier:cid');

import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { Factory, CryptoKey } from '@muisit/cryptokey';

// Resolution of Controlled Identifiers (https://www.w3.org/TR/cid-1.0/): URLs that
// refer to a document containing the verification methods of the controller.
// The URL comes from a credential, so it is attacker controlled. We only allow https, refuse
// addresses on internal networks (checked at connection time, so DNS rebinding does not help),
// do not follow redirects and limit time and size of the response.
// Set CID_ALLOW_INSECURE=true to allow http and internal addresses (development only).

const MAX_SIZE = 64 * 1024;
const TIMEOUT = 5000;
const CACHE_TIME = 5 * 60 * 1000;
const CACHE_SIZE = 100;

const allowInsecure = () => process.env.CID_ALLOW_INSECURE === 'true';

const blocked = new net.BlockList();
for (const [net4, prefix] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
    ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 4], ['240.0.0.0', 4]] as [string, number][]) {
    blocked.addSubnet(net4, prefix, 'ipv4');
}
for (const [net6, prefix] of [['::', 128], ['::1', 128], ['::ffff:0:0', 96], ['64:ff9b::', 96], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8]] as [string, number][]) {
    blocked.addSubnet(net6, prefix, 'ipv6');
}

function isBlockedAddress(address:string):boolean {
    const family = net.isIP(address);
    if (family === 0) {
        return true;
    }
    return blocked.check(address, family === 6 ? 'ipv6' : 'ipv4');
}

function safeLookup(hostname:string, options:any, callback:any) {
    dns.lookup(hostname, { ...options, all: true }, (err:any, addresses:any) => {
        if (err) {
            return callback(err);
        }
        if (!allowInsecure()) {
            for (const a of addresses) {
                if (isBlockedAddress(a.address)) {
                    return callback(new Error('CID host resolves to a non-public address'));
                }
            }
        }
        if (options?.all) {
            return callback(null, addresses);
        }
        return callback(null, addresses[0].address, addresses[0].family);
    });
}

function fetchJson(url:URL):Promise<any> {
    return new Promise((resolve, reject) => {
        const secure = url.protocol === 'https:';
        const client = secure ? https : http;
        let done = false;
        const finish = (err:any, value?:any) => {
            if (done) return;
            done = true;
            clearTimeout(deadline);
            err ? reject(err) : resolve(value);
        };
        const req = client.request(url, {
            method: 'GET',
            headers: { accept: 'application/cid+json, application/json' },
            lookup: safeLookup as any,
            timeout: TIMEOUT,
        }, (res) => {
            if (res.statusCode !== 200) {
                res.resume();
                return finish(new Error('CID document request failed with status ' + res.statusCode));
            }
            const chunks:Buffer[] = [];
            let size = 0;
            res.on('data', (chunk:Buffer) => {
                size += chunk.length;
                if (size > MAX_SIZE) {
                    req.destroy(new Error('CID document too large'));
                    return;
                }
                chunks.push(chunk);
            });
            res.on('end', () => {
                try {
                    finish(null, JSON.parse(Buffer.concat(chunks).toString('utf8')));
                }
                catch (e) {
                    finish(e);
                }
            });
            res.on('error', finish);
        });
        const deadline = setTimeout(() => req.destroy(new Error('CID document request timed out')), TIMEOUT * 2);
        req.on('timeout', () => req.destroy(new Error('CID document request timed out')));
        req.on('error', finish);
        req.end();
    });
}

interface CacheEntry {
    expires: number;
    doc: any;
}
const cache = new Map<string, CacheEntry>();

async function retrieveCidDocument(url:URL):Promise<any> {
    const key = url.href;
    const hit = cache.get(key);
    if (hit && hit.expires > Date.now()) {
        return hit.doc;
    }

    // IP literals bypass the DNS lookup, so check them here
    const host = url.hostname.replace(/^\[|\]$/g, '');
    if (net.isIP(host) && !allowInsecure() && isBlockedAddress(host)) {
        throw new Error('CID host is a non-public address');
    }

    const doc = await fetchJson(url);
    if (cache.size >= CACHE_SIZE) {
        cache.delete(cache.keys().next().value!);
    }
    cache.set(key, { expires: Date.now() + CACHE_TIME, doc });
    return doc;
}

export function clearCidCache() {
    cache.clear();
}

async function keyFromVerificationMethod(vm:any):Promise<CryptoKey|null> {
    if (vm.publicKeyJwk) {
        return await Factory.createFromJWK(vm.publicKeyJwk);
    }
    if (typeof vm.publicKeyMultibase === 'string') {
        return await Factory.createFromDIDKey('did:key:' + vm.publicKeyMultibase);
    }
    return null;
}

/**
 * Resolve the signing key of a Controlled Identifier URL.
 * @param identifier the URL of the controlled identifier document
 * @param keyRef optional fragment (without #) of the verification method. Defaults to the first assertionMethod
 */
export async function resolveCid(identifier:string, keyRef?:string):Promise<CryptoKey|null> {
    const url = new URL(identifier);
    url.hash = '';
    if (url.username || url.password || (url.protocol !== 'https:' && !(allowInsecure() && url.protocol === 'http:'))) {
        throw new Error('Controlled identifier must be a https URL');
    }

    const doc = await retrieveCidDocument(url);
    if (!doc || typeof doc.id !== 'string' || new URL(doc.id).href !== url.href) {
        throw new Error('Controlled identifier document id does not match the identifier');
    }

    // only methods that are listed in assertionMethod may be used to sign credentials
    const methods:any[] = Array.isArray(doc.assertionMethod) ? doc.assertionMethod : [];
    const wanted = keyRef ? new URL('#' + keyRef, url).href : null;

    const embedded = Array.isArray(doc.verificationMethod) ? doc.verificationMethod : [];
    for (const entry of methods) {
        const id = typeof entry === 'string' ? entry : entry?.id;
        if (typeof id !== 'string') continue;
        const absoluteId = new URL(id, url).href;
        if (wanted && absoluteId !== wanted) continue;

        const vm = typeof entry === 'object'
            ? entry
            : embedded.find((m:any) => typeof m?.id === 'string' && new URL(m.id, url).href === absoluteId);
        if (!vm) continue;
        if (typeof vm.controller !== 'string' || new URL(vm.controller, url).href !== url.href) {
            debug('verification method is not controlled by the identifier', vm.id);
            continue;
        }
        return await keyFromVerificationMethod(vm);
    }
    return null;
}
