import Debug from 'debug';
const debug = Debug('verifier:verifiers');

import { loadJsonFiles } from "utils/loadJsonFiles";
import { resolveConfPath } from 'utils/resolveConfPath';
import { VerifierOptions, Verifier } from './Verifier';

interface VerifierStoreType {
    [x:string]: Verifier;
}
const VerifierStore:VerifierStoreType = {};

export function getVerifierStore() {
    return VerifierStore;
}

export async function createVerifiers() {
    try {
        const options = loadJsonFiles<VerifierOptions>({path: resolveConfPath('verifiers')});
        for (const opt of options.asArray) {
            if (!Object.keys(VerifierStore).includes(opt.name)) {
                const verifier = new Verifier(opt);
                await verifier.initialise();
                VerifierStore[verifier.name] = verifier;
            }
        }
        debug("loaded verifiers", Object.keys(VerifierStore));
    }
    catch (e) {
        console.error("Caught exception on verifier initialisation", e);
    }
}
