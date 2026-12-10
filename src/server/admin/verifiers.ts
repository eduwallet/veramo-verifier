import { Request, Response } from 'express'
import { getVerifierStore } from 'verifier/VerifierStore';
import { DataList, verifierToScheme } from './types.js';

export async function listVerifiers(request: Request, response: Response) {
    try {
        const verifiers = Object.values(getVerifierStore()).sort((a, b) => a.name.localeCompare(b.name));
        const data:DataList = {
            offset: 0,
            count: verifiers.length,
            pagesize: 50,
            data: verifiers.map((v, index) => verifierToScheme(v, index + 1))
        };

        return response.status(200).json(data);
    }
    catch (e) {
        response.header('Content-Type', 'application/json')
        return response.status(500).json({"error": JSON.stringify(e)});
    }
}
