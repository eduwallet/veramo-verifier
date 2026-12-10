import { getDbConnection } from "database/index";
import { Identifier, Key } from "database/entities/index";
import moment from "moment";
import { PresentationDefinition } from "presentations/PresentationStore";
import { Verifier } from "verifier/Verifier";

export interface DataList {
    offset: number;
    count: number;
    pagesize: number;
    data: any[];
}

export interface KeyScheme
{
    kid:string;
    type: string;
    publicKey: string;
    isController: boolean;
}


export interface IdentifierScheme
{
    did: string;
    provider: string;
    alias: string;
    path?:string;
    services?:string;
    saved: string;
    updated:string;
    keys:KeyScheme[];
}

export async function identifierToScheme(id:Identifier) {
    const retval:IdentifierScheme = {
        did: id.did,
        provider: id.provider || '',
        alias: id.alias || '',
        ...(id.path && {path: id.path}),
        ...(id.services && {services: id.services}),
        saved: moment(id.saveDate).format('YYYY-MM-DD HH:mm:ss'),
        updated: moment(id.updateDate).format('YYYY-MM-DD HH:mm:ss'),
        keys: []
    };

    const dbConnection = getDbConnection();
    const keys = dbConnection.getRepository(Key);
    id.keys = await keys.createQueryBuilder('key').relation(Identifier, "keys").of(id).loadMany();

    for(const key of id.keys) {
        retval.keys.push({
            kid: key.kid,
            type: key.type,
            publicKey: key.publicKeyHex,
            isController: key.kid === id.controllerKeyId
        });
    }
    return retval;
}

export interface PresentationScheme
{
    id:number;
    shortname:string;
    name:string;
    purpose:string;
    input_descriptors?:string;
    query?:string;
}

// the id is only a sequence number in the listing, the shortname identifies the presentation
export function presentationToScheme(data:PresentationDefinition, id:number)
{
    const retval:PresentationScheme = {
        id,
        shortname: data.id,
        name: data.name,
        purpose: data.purpose,
        ...(data.input_descriptors && {input_descriptors: JSON.stringify(data.input_descriptors)}),
        ...(data.query && {query: JSON.stringify(data.query)})
    };
    return retval;
}


export interface VerifierScheme
{
    id:number;
    name:string;
    path:string;
    did:string;
    admin_token:string;
    presentations:string;
    metadata?:string;
}

// the id is only a sequence number in the listing, the name identifies the verifier
export function verifierToScheme(data:Verifier, id:number)
{
    const retval:VerifierScheme = {
        id,
        path: data.path,
        name: data.name,
        did: data.did,
        presentations: JSON.stringify(data.presentations ?? []),
        admin_token: data.adminToken,
        ...(data.metadata && {metadata: JSON.stringify(data.metadata)})
    };
    return retval;
}
