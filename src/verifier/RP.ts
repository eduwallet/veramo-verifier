import Debug from 'debug';
const debug = Debug("verifier:rp");

import { Verifier } from "./Verifier";
import { v4 } from 'uuid';
import { DCQLSubmission, ExtractedCredential } from "./DCQLSubmission";
import { DCQL, Message } from "types";
import { PresentationDefinition } from "presentations/PresentationStore";
import { CryptoKey, Factory } from "@muisit/cryptokey";
import { JWT } from "@muisit/simplejwt";
import { AuthorizationRequest } from "types/authrequest";
import { AuthorizationResponse, Presentation, PresentationResult } from "types/authresponse";
import { createRequest_v28 } from "./createRequest_v28";
import { createRequest_v25 } from "./createRequest_v25";
import { PresentationSubmission } from "./PresentationSubmission";
import { Session } from "database/entities/Session";
import { findKeyOfJwt } from "@utils/findKeyOfJwt";
import { jwkThumbprint } from "@utils/jwkThumbprint";

// allowed clock difference in seconds when checking exp and iat of an id_token
const idTokenClockSkew = 60;

// https://www.rfc-editor.org/rfc/rfc9278.html
const jwkThumbprintURN = 'urn:ietf:params:oauth:jwk-thumbprint';
function isJwkThumbprintSubject(subject:any) {
    return typeof(subject) == 'string' && subject.startsWith(jwkThumbprintURN);
}

export enum RPStatus {
    INIT = 'INITIALIZED',
    CREATED = 'AUTHORIZATION_REQUEST_CREATED',
    RETRIEVED = 'AUTHORIZATION_REQUEST_RETRIEVED',
    PROCESSING = 'RESPONSE_PROCESSING',
    RESPONSE = 'RESPONSE_RECEIVED'
}

interface Credentials {
    [x:string]: ExtractedCredential[];
}

export interface VPResult {
    issuer?:string;
    credentials?:Credentials;
    nonce?:string;
    state?:string;
    messages:Message[];
    // only in the check-offer response of a presentation during issuance request
    presentationDuringIssuanceSession?:string;
    responseCode?:string;
}

export class RP {
    public verifier:Verifier;
    public presentation?:PresentationDefinition;
    public dcql?:DCQL;
    public session:Session;

    public constructor(v:Verifier, p:PresentationDefinition|DCQL, s:Session) {
        this.verifier = v;
        if (p && (p as PresentationDefinition).id && typeof(p) == 'object') {
            this.presentation = p as PresentationDefinition;
        }
        else if (p && (p as DCQL).credentials) {
            this.dcql = p as DCQL;
        }
        this.session = s;
        if (!s.data.created) {
            s.data.created = new Date();
            s.data.lastUpdate = new Date();
        }
        if (!this.session.data.result) {
            this.session.data.result = {
                messages:[]
            };
        }
    }

    public async toJWT(payload:any, type:string, wallet_nonce?:string):Promise<string> {
        const jwt = new JWT();
        jwt.header = {
            alg: this.verifier.signingAlgorithm(),
            kid: this.verifier.identifier!.did + '#' + Factory.getKeyReference(this.verifier.identifier!.did),
            typ: type
        };
        jwt.payload = payload;

        if (wallet_nonce) {
            jwt.payload!.wallet_nonce = wallet_nonce;
        }

        await jwt.sign(this.verifier.key!);
        this.session.data.lastUpdate = new Date();
        return jwt.token;
    }

    public createAuthorizationRequest(): AuthorizationRequest {
        this.session.data.status = RPStatus.CREATED;
        this.session.data.nonce = v4();
        if (this.dcql) {
            this.session.data.authorizationRequest = createRequest_v28(this, this.dcql);
        }
        else if (this.presentation?.query && Object.keys(this.presentation?.query).length) {
            this.session.data.authorizationRequest = createRequest_v28(this, this.presentation.query);
        }
        else if (this.presentation?.input_descriptors) {
            this.session.data.authorizationRequest = createRequest_v25(this);
        }
        else {
            console.error("dcql", this.dcql);
            console.error("presentation", this.presentation);
            throw new Error("missing query values");
        }
        this.session.data.lastUpdate = new Date();
        return this.session.data.authorizationRequest;
    }

    public async parseIDToken(token:string)
    {
        // this implements parsing the SIOPv2 id_token
        let jwt:JWT;
        try {
            jwt = JWT.fromToken(token);
            // should not occur
            if (!jwt) {
                return false;
            }
        }
        catch {
            return this.idTokenError('Could not decode JWT', token);
        }

        // https://openid.net/specs/openid-connect-self-issued-v2-1_0-13.html#section-11
        // iss and sub must be equal
        // TODO: Sphereon only sends iss, not sub....
        if (jwt.payload?.iss && jwt.payload?.sub && jwt.payload.iss != jwt.payload.sub) {
            return this.idTokenError('iss and sub claims invalid', token);
        }

        const subject = jwt.payload?.sub ?? jwt.payload?.iss;
        let skey:CryptoKey|null;
        // https://openid.net/specs/openid-connect-self-issued-v2-1_0-13.html#section-8
        // the JWK Thumbprint subject syntax type requires the key in sub_jwk, the DID type forbids it
        if (jwt.payload?.sub_jwk || isJwkThumbprintSubject(subject)) {
            skey = await this.keyFromSubJwk(jwt, subject, token);
            if (!skey) {
                return false;
            }
        }
        else {
            skey = await findKeyOfJwt(jwt);
            if (!skey) {
                return this.idTokenError('Could not find a signing key', token);
            }
        }

        if (!await jwt.verify(skey)) {
            return this.idTokenError('Signature could not be validated', token);
        }
        if (!this.validateIDTokenClaims(jwt, token)) {
            return false;
        }
        this.session.data.result!.issuer = jwt.payload!.iss ?? subject;
        return true;
    }

    // https://openid.net/specs/openid-connect-self-issued-v2-1_0-13.html#section-11.1
    // validation of a Self-Issued ID Token using the JWK Thumbprint subject syntax type
    private async keyFromSubJwk(jwt:JWT, subject:any, token:string): Promise<CryptoKey|null>
    {
        const subJwk = jwt.payload?.sub_jwk;
        if (!subJwk || typeof(subJwk) != 'object') {
            this.idTokenError('Missing sub_jwk claim for JWK Thumbprint subject', token);
            return null;
        }
        if (typeof(subject) != 'string' || !subject.length) {
            this.idTokenError('Missing sub claim', token);
            return null;
        }
        if (subject.startsWith('did:')) {
            this.idTokenError('sub_jwk claim is not allowed for a DID subject', token);
            return null;
        }

        const thumbprint = jwkThumbprint(subJwk);
        if (!thumbprint) {
            this.idTokenError('Unsupported or invalid key in sub_jwk claim', token);
            return null;
        }
        // the normative text requires a bare base64url thumbprint, but the examples in the spec
        // use the RFC 9278 URN form, so accept both
        if (subject != thumbprint && subject != jwkThumbprintURN + ':sha-256:' + thumbprint) {
            this.idTokenError('sub claim does not match thumbprint of sub_jwk', token);
            return null;
        }

        const allowedAlgs:string[] = this.verifier.getMetadata().id_token_signing_alg_values_supported ?? [];
        if (!jwt.header?.alg || !allowedAlgs.includes(jwt.header.alg)) {
            this.idTokenError('Signing algorithm not supported', token);
            return null;
        }

        try {
            return await Factory.createFromJWK(subJwk);
        }
        catch {
            this.idTokenError('Could not create a key from sub_jwk claim', token);
            return null;
        }
    }

    // https://openid.net/specs/openid-connect-self-issued-v2-1_0-13.html#section-11.1
    // steps 2 (aud), 6 (exp) and 7 (nonce)
    private validateIDTokenClaims(jwt:JWT, token:string): boolean
    {
        const payload = jwt.payload ?? {};

        // aud must contain the client_id we sent. Depending on the request version that is
        // either the plain DID or the DID prefixed with the client identifier prefix
        const sentClientId = this.session.data.authorizationRequest?.client_id;
        const clientIds = [this.verifier.clientId(), 'decentralized_identifier:' + this.verifier.clientId()];
        if (sentClientId) {
            clientIds.push(sentClientId);
        }
        const audiences:any[] = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
        if (!audiences.some((aud) => typeof(aud) == 'string' && clientIds.includes(aud))) {
            return this.idTokenError('aud claim does not contain our client_id', token);
        }

        // the current time must be before exp, allowing for a small clock skew
        const now = Math.floor(Date.now() / 1000);
        if (typeof(payload.exp) != 'number') {
            return this.idTokenError('Missing or invalid exp claim', token);
        }
        if (now > payload.exp + idTokenClockSkew) {
            return this.idTokenError('ID token has expired', token);
        }
        if (typeof(payload.iat) == 'number' && payload.iat > now + idTokenClockSkew) {
            return this.idTokenError('ID token was issued in the future', token);
        }

        // the nonce must be present and equal to the nonce of this session. Each session
        // gets a fresh nonce, so a token replayed into another session fails here
        if (!payload.nonce || payload.nonce !== this.session.data.nonce) {
            return this.idTokenError('nonce claim does not match the request', token);
        }
        return true;
    }

    private idTokenError(message:string, token:string): false
    {
        this.session.data.result!.messages.push({
            code: 'INVALID_JWT',
            message: message,
            jwt: token
        });
        return false;
    }

    public async processResponse(state:string, response:AuthorizationResponse, awaitVerification:boolean = false) {
        // whatever happens, our state switches to RESPONSE to indicate we received something
        this.session.data.status = RPStatus.PROCESSING;

        this.session.data.result = {
            state: state,
            messages: []
        }

        if (this.session.uuid != state) {
            this.session.data.result.messages.push({
                code: 'INVALID_STATE',
                message: 'Verifier states did not match',
                expectedState: this.session.uuid,
                receivedState: state
            });
            // no need to proceed further, something really bad is going on and the content
            // of the response simply cannot be trusted at all
            this.session.data.status = RPStatus.RESPONSE;
            return this.session.data.result;
        }

        // we may get an id_token in the response to signal the wallet holder key
        if (response.id_token)
        {
            if(!await this.parseIDToken(response.id_token)) {
                this.session.data.result!.messages.push({
                    code: 'INVALID_ID_TOKEN',
                    message: 'Could not parse and validate ID token',
                    payload: response.id_token
                });
            }
        }

        if (response.vp_token) {
            // https://openid.net/specs/openid-4-verifiable-presentations-1_0-28.html#section-8.1
            // vp_token:
            // REQUIRED. This is a JSON-encoded object containing entries where the key is the id value used for a
            // Credential Query in the DCQL query and the value is an array of one or more Presentations that match
            // the respective Credential Query. 
            let resultObject = null;
            try {
                resultObject = JSON.parse(response.vp_token);
            }
            catch (e) {
                debug('Verification response is not a JSON encoded string with tokens', e);
            }
            if (!resultObject && typeof(response.vp_token) == 'string') {
                resultObject = response.vp_token;
            }

            if (resultObject) {
                if (awaitVerification) {
                    // presentation during issuance: the wallet gets a value that is only released
                    // after a successful verification, so we have to wait for the outcome
                    await this.parseVPToken(resultObject);
                }
                else {
                    // purposely NOT awaiting this async method, so we can return to the wallet quickly
                    this.parseVPToken(resultObject);
                }
            }
            else {
                this.session.data.result!.messages.push({
                    code: 'INVALID_RESPONSE',
                    message: 'Invalid vp_token'
                });
            }
        }
        else {
            this.session.data.result!.messages.push({
                code: 'INVALID_RESPONSE',
                message: 'Missing vp_token'
            });
        }
        //this.session.data.status = RPStatus.RESPONSE;
        await this.verifier.sessionManager.set(this.session);
        return this.session.data.result;
    }

    private async parseVPToken(vptoken:PresentationResult) 
    {
        try {
            if (this.dcql || this.presentation?.query) {
                await this.parseDCQLToken(vptoken, this.dcql ?? this.presentation!.query);
            }
            else {
                await this.parsePresentation(vptoken as unknown as Presentation);
            }
        }
        catch (e) {
            debug("caught error while processing presentation", e);
        }
        this.session.data.status = RPStatus.RESPONSE;
        await this.verifier.sessionManager.set(this.session);
    }

    private async parseDCQLToken(vptoken:PresentationResult, query:DCQL)
    {
        // https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html#section-8.1
        //  vp_token: REQUIRED. This is a JSON-encoded object containing entries where the key is the id value used for a Credential Query in the DCQL query and the value is an array of one or more Presentations that match the respective Credential Query. 
        if (!vptoken || Object.keys(vptoken).length == 0) {
            this.session.data.result!.messages.push({
                code: 'NO_CREDENTIALS_FOUND',
                message: 'Response does not contain credentials',
                payload: vptoken
            });
            return;
        }

        this.session.data.result!.credentials = {};
        for (const presentation of query.credentials) {
            const submission = new DCQLSubmission(this, query, presentation, vptoken[presentation.id]);

            await submission.validate();
            if (submission.messages.length) {
                this.session.data.result!.messages = this.session.data.result!.messages.concat(submission.messages);
            }

            this.session.data.result!.credentials[presentation.id] = submission.credentials;
        }
        return this.session.data.result;
    }

    private async parsePresentation(vptoken:Presentation)
    {
        // https://openid.net/specs/openid-4-verifiable-presentations-1_0-22.html#section-7.1
        // vp_token: REQUIRED. 
        // In case Presentation Exchange was used, it is a JSON String or JSON object that MUST contain a single
        // Verifiable Presentation or an array of JSON Strings and JSON objects each of them containing a
        // Verifiable Presentations. Each Verifiable Presentation MUST be represented as a JSON string (that is a
        // base64url-encoded value) or a JSON object depending on a format as defined in Appendix A of OpenID4VCI
        if (!vptoken) {
            this.session.data.result!.messages.push({
                code: 'NO_CREDENTIALS_FOUND',
                message: 'Response does not contain credentials',
                payload: vptoken
            });
            return;
        }

        let tokens:string[] = vptoken as string[];
        if (!Array.isArray(tokens) && typeof(vptoken) == 'string') {
            tokens = [vptoken];
        }
        this.session.data.result!.credentials = {};
        for (const token of tokens) {
            const submission = new PresentationSubmission(this, token);

            await submission.validate();
            if (submission.messages.length) {
                this.session.data.result!.messages = this.session.data.result!.messages.concat(submission.messages);
            }

            this.session.data.result!.credentials[submission.id] = submission.credentials;
        }
    }
}