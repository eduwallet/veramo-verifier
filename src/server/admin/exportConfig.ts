import { getDbConnection } from 'database/index';
import { Identifier } from 'database/entities/index';
import { getPresentationStore, PresentationDefinition } from 'presentations/PresentationStore';
import { getVerifierStore } from 'verifier/VerifierStore';
import { Verifier } from 'verifier/Verifier';
import { sendErrorResponse } from 'server/sendErrorResponse'
import { ArchiveFile, exportConfigAsZip } from 'utils/exportConfigAsZip';
import { Request, Response } from 'express'

export async function exportConfig(request: Request, response: Response) {
    try {
        response.set({
            'Content-Type': 'application/zip',
            'Content-Disposition': 'attachment; filename="configuration.zip"',
        });
        await exportConfigAsZip(response, await createFiles());
        return response;
    } 
    catch (e) {
        return sendErrorResponse(response, 500, {
                error: (e as Error).message,
            },
            e
        );
    }
}

async function createFiles()
{
    return [
        ...await addPresentations(),
        ...await addDids(),
        ...await addVerifiers()
    ];
}

async function addPresentations(): Promise<ArchiveFile[]>
{
    return Object.values(getPresentationStore()).map((obj) => ({content: presentationToJson(obj), path: '/presentations', name: obj.id + '.json'}));
}
function presentationToJson(obj:PresentationDefinition):string
{
    return JSON.stringify(obj, null, 4);
}
async function addDids(): Promise<ArchiveFile[]>
{
    const dbConnection = getDbConnection();
    const ids = dbConnection.getRepository(Identifier);
    const objs =  await ids.createQueryBuilder('identifier')
        .innerJoinAndSelect("identifier.keys", "key")
        .orderBy("identifier.did").getMany();
    const retval:ArchiveFile[] = [];
    for (const obj of objs) {
        retval.push({content: didToJson(obj), path: '/dids', name: (obj.alias ?? obj.did) + '.json'});
    }
    return retval;
}
function didToJson(obj:Identifier):string
{
    return JSON.stringify({
        did: obj.did,
        ...(obj.alias && {alias: obj.alias}),
        ...(obj.path && {path: obj.path}),
        ...(obj.services && {service: obj.services}),
        type: obj.keys[0].type,
        provider: obj.provider
    }, null, 4);
}
async function addVerifiers(): Promise<ArchiveFile[]>
{
    return Object.values(getVerifierStore()).map((obj) => ({content: verifierToJson(obj), path: '/verifiers', name: obj.name + '.json'}));
}
function verifierToJson(obj:Verifier):string
{
    return JSON.stringify({
        name: obj.name,
        path: obj.path,
        ...(obj.adminToken && {adminToken: obj.adminToken}),
        did: obj.did,
        presentations: obj.presentations ?? [],
        ...(obj.allowedRedirectUris.length && {allowedRedirectUris: obj.allowedRedirectUris}),
        ...(obj.metadata && {metadata: obj.metadata})
    }, null, 4);
}
