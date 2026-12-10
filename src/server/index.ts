import Debug from 'debug';
const debug = Debug(`verifier:server`)

import express from 'express';
import morgan from 'morgan'
import cors from 'cors'

import { getVerifierStore } from 'verifier/VerifierStore';
import { bearerAdminForVerifier } from './bearerAdminForVerifier';
import { dumpExpressRoutes } from '@utils/dumpExpressRoutes';
import { createRoutesForVerifier } from './createRoutesForVerifier';
import { createRoutesForAdmin } from './admin/createRoutesForAdmin';
import { getDIDConfigurationStore } from 'dids/Store';
import { getDidWebSpec } from './endpoints/getDidSpec';
import { isSingleTenant } from '@utils/isSingleTenant';

const PORT = process.env.PORT ? Number.parseInt(process.env.PORT) : 5000
const LISTEN_ADDRESS = process.env.LISTEN_ADDRESS ?? '0.0.0.0'

export async function initialiseServer() {
    const app = express();
    app.use(morgan('combined')); // use combined logging output
    app.use(express.urlencoded({ extended: true }));
    app.use(express.json({ limit: '50mb' }));
    app.use(cors({origin: '*', credentials: true, optionsSuccessStatus: 204}));

    // serving root page to accomodate ngrok
    app.get('/', (req, res) => {
        res.send(`<html><body><h1>Restricted Verifier API is running 🎉</h1></body></html>`);
    });

    createRoutesForAdmin(app);

    const store = getVerifierStore();
    let verifiers = Object.values(store);
    if (isSingleTenant() && verifiers.length > 1) {
        console.warn(`SINGLE_TENANT is set: serving verifier '${verifiers[0].name}', skipping ${verifiers.slice(1).map((v) => `'${v.name}'`).join(', ')}`);
        verifiers = verifiers.slice(0, 1);
    }
    debug('creating routes for each verifier instance', verifiers.map((v) => v.name));
    for (const verifier of verifiers) {
        bearerAdminForVerifier(verifier);
        await createRoutesForVerifier(verifier, app);
    }

    const rootRouter = express.Router();
    app.use('/', rootRouter);
    const didStore = getDIDConfigurationStore();
    const dids = await didStore.keysWithPath();
    for (const did of dids) {
      const didValue = await didStore.get(did);
      if (didValue?.identifier.path && didValue?.identifier.path.length) {
        getDidWebSpec(rootRouter, didValue);
      }
    }

    debug("starting express server");
    app.listen(PORT, LISTEN_ADDRESS);
  
    dumpExpressRoutes(app);
}
