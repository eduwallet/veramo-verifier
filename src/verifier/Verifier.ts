import { RP } from './RP'
import { Router } from "express";
import { EventEmitter } from "typeorm/platform/PlatformTools";
import { getBaseUrl } from "@utils/getBaseUrl";
import { isSingleTenant } from "@utils/isSingleTenant";
import { DIDDocument } from "did-resolver";
import { getPresentationStore, PresentationDefinition } from "presentations/PresentationStore";
import { StatusList } from "statuslist/StatusList";
import { SessionStateManager } from '@utils/SessionStateManager';
import { CryptoKey, Factory } from '@muisit/cryptokey';
import { getDIDConfigurationStore } from 'dids/Store';
import { Identifier, Session } from 'database/entities';

export interface VerifierOptions {
    name:string;
    did:string;
    adminToken:string;
    path:string;
    presentations:string[];
    metadata?: any;
    allowedRedirectUris?:string[];
}

export class Verifier {
    public name:string;
    public did:string;
    public identifier?:Identifier|null;
    public adminToken:string;
    public key?:CryptoKey;
    public router:Router|undefined;
    public path:string;
    public eventEmitter:EventEmitter;
    public sessionManager:SessionStateManager;
    public presentations:string[];
    public sessions:Map<string,RP>;
    public statusList:StatusList;
    public metadata?:any;
    public allowedRedirectUris:string[];

    public constructor(opts:VerifierOptions)
    {
        this.name = opts.name;
        this.did = opts.did;
        this.adminToken = opts.adminToken;
        this.path = opts.path;
        this.eventEmitter = new EventEmitter();
        this.sessionManager = new SessionStateManager(this.name);
        this.sessions = new Map();
        this.presentations = opts.presentations;
        this.statusList = new StatusList();
        this.metadata = opts.metadata;
        this.allowedRedirectUris = opts.allowedRedirectUris ?? [];
    }

    public async initialise() {
        const store = getDIDConfigurationStore();
        if (!this.did) {
            throw new Error('Missing issuer did configuration');
        }

        const keymaterial = await store.get(this.did);
        
        if (!keymaterial?.identifier || !keymaterial.identifier.keys || !keymaterial.key) {
            throw new Error("Missing keys or identifier");
        }
        this.identifier = keymaterial.identifier;
        this.key = keymaterial.key;
    }
    
    public clientId()
    {
        // https://openid.net/specs/openid-connect-self-issued-v2-1_0-13.html#section-7.2.3
        return this.identifier!.did; // workaround for UniMe, which only supports the client_id_scheme 'did'
    }

    // external url of this verifier
    public basePath()
    {
        return getBaseUrl() + (isSingleTenant() ? '' : '/' + this.name);
    }

    // path prefix of the endpoints of this verifier, relative to the base url
    public routePath()
    {
        return isSingleTenant() ? '' : this.path;
    }

    public async getRPForSession(session:Session): Promise<RP> {
        if (session.data.presentationId) {
            return new RP(this, this.getPresentation(session.data.presentationId)!, session);
        }
        else if(session.data.dcql) {
            return new RP(this, session.data.dcql, session);
        }
        throw new Error("No relying party could be created");
    }

    public signingAlgorithm():string
    {
        return this.key!.algorithms()[0];
    }

    public getMetadata() {
        return Object.assign({}, {
            // https://www.rfc-editor.org/rfc/rfc7591.html#section-2
            // https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
            "client_name": this.name,
            "id_token_signing_alg_values_supported": ['EdDSA','ES256', 'ES256K', 'RS256'],
            "request_object_signing_alg_values_supported": ['EdDSA','ES256', 'ES256K', 'RS256'],
            "response_types_supported": ['vp_token'], // , 'id_token',
            //"scopes_supported": [Scope.OPENID],
            "subject_types_supported": ['pairwise'],
            // https://openid.net/specs/openid-connect-self-issued-v2-1_0-13.html#section-7.5
            "subject_syntax_types_supported": ['urn:ietf:params:oauth:jwk-thumbprint', 'did:jwk', 'did:key'],
            "vp_formats_supported": this.vpFormats()
        }, this.metadata ?? {});
    }

    public vpFormats():any {
        // we stick to ES256 for all alg values, because DIIP requires that and this reduces complexity
        return {
            // https://openid.net/specs/openid-4-verifiable-presentations-1_0-28.html#appendix-B.1.3.1.3
            "jwt_vc_json": {
                "alg_values": ['ES256']
            },
            // unknown what we actually need to display here: the VCDM1 setup (plain JWT) or the IETF setup (SD-JWT)
            "vc+sd-jwt": {
                "alg_values": ['ES256'],
                "sd-jwt_alg_values": ['ES256'],
                "kb-jwt_alg_values": ["ES256"]
            },
            // https://openid.net/specs/openid-4-verifiable-presentations-1_0-28.html#appendix-B.3.4
            "dc+sd-jwt": {
                // DIIPv4 requires ES256, so just stick to that for now
                "sd-jwt_alg_values": ['ES256'],
                "kb-jwt_alg_values": ["ES256"]
            }
        };
    }

    public async getDidDoc():Promise<DIDDocument> {
        if (!this.identifier!.did.startsWith('did:web:')) {
            throw new Error("no DID document for non-webbased did");
        }
        const didDoc = await Factory.toDIDDocument(this.key!, this.identifier!.did, [{
            "id": this.identifier!.did + '#oid4vp',
            "type": "OID4VP",
            "serviceEndpoint": getBaseUrl()
        }
        ], "JsonWebKey2020");
    
        return didDoc;
    }

    public getPresentation(presentationId:string): PresentationDefinition|null
    {
        if (this.presentations.includes(presentationId)) {
            const store = getPresentationStore();
            if (store[presentationId]) {
                return Object.assign({}, store[presentationId]);
            }
        }
        return null;
    }
}