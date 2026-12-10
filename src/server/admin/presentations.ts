import { Request, Response } from 'express'
import { getPresentationStore } from 'presentations/PresentationStore';
import { DataList, presentationToScheme } from './types.js';

export async function listPresentations(request: Request, response: Response) {
    try {
        const presentations = Object.values(getPresentationStore()).sort((a, b) => (a.name ?? '').localeCompare(b.name ?? ''));
        const data:DataList = {
            offset: 0,
            count: presentations.length,
            pagesize: 50,
            data: presentations.map((p, index) => presentationToScheme(p, index + 1))
        };

        return response.status(200).json(data);
    }
    catch (e) {
        response.header('Content-Type', 'application/json')
        return response.status(500).json({"error": JSON.stringify(e)});
    }
}
