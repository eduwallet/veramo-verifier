import Debug from 'debug';
import { Request, Response } from 'express'
import { sendErrorResponse } from '../sendErrorResponse';
import { Verifier } from 'verifier/Verifier';
import passport from 'passport';
import { replaceParamsInUrl } from '@utils/replaceParamsInUrl';
import { getBaseUrl } from '@utils/getBaseUrl';
import { PresentationDuringIssuanceState, validateRedirectUri } from 'verifier/PresentationDuringIssuance';

const debug = Debug("verifier:createOffer");
interface CreateOfferRequest {
    dcql:any;
    presentation_during_issuance?:boolean;
    redirectUri?:string;
}

interface CreateOfferResponse {
    state: string;
    checkUri: string;
    requestUri: string;
}

export function createDcqlOffer(verifier: Verifier, createOfferPath: string, offerPath: string, responsePath:string, checkPath:string) {
    debug("creating route for createDcqlOffer at ", createOfferPath);
    verifier.router!.post(createOfferPath,
        passport.authenticate(verifier.name + '-admin', { session: false }),
        async (request: Request<CreateOfferRequest>, response: Response<CreateOfferResponse>) => {
        try {
            debug("received request to create a Verification Offer from ", verifier.name, request.body);
            const session = await verifier.sessionManager.get('');
            const requestByReferenceURI = getBaseUrl() + replaceParamsInUrl(offerPath, {state:session.uuid});
            const checkUri = getBaseUrl() + replaceParamsInUrl(checkPath, {state:session.uuid });
            // https://openid.net/specs/openid-connect-self-issued-v2-1_0-13.html#section-9
            // "when using request_uri, the only other required parameter ... is client_id"
            const requestUri = 'openid4vp://?request_uri=' + encodeURIComponent(requestByReferenceURI) + '&client_id=decentralized_identifier:' + encodeURIComponent(verifier.clientId());

            // convert the query to proper JSON, throws an error if it fails
            if (typeof(request.body.dcql) == 'string') {
                try {
                    session.data.dcql = JSON.parse(request.body.dcql);
                }
                catch (e) {
                    return sendErrorResponse(response, 400, 'DCQL JSON string could not be parsed', e);
                }
            }
            else if (request.body.dcql && Object.keys(request.body.dcql) && request.body.dcql.credentials) {
                session.data.dcql = request.body.dcql;
            }
            else {
                return sendErrorResponse(response, 400, 'DCQL JSON object not found');
            }

            // presentation during issuance (see DESIGN_PRESENTATION_DURING_ISSUANCE.md, 4.2.3)
            if (request.body.presentation_during_issuance === true) {
                const state:PresentationDuringIssuanceState = {};
                if (request.body.redirectUri !== undefined) {
                    const error = validateRedirectUri(verifier, request.body.redirectUri);
                    if (error) {
                        return sendErrorResponse(response, 400, error);
                    }
                    state.redirectUri = request.body.redirectUri;
                }
                session.data.presentationDuringIssuance = state;
            }
            else if (request.body.redirectUri !== undefined) {
                return sendErrorResponse(response, 400, 'redirectUri requires presentation_during_issuance');
            }

            const rp = await verifier.getRPForSession(session);
            if (!rp) {
                throw new Error("RP instance not configured");
            }
            else {
                rp.createAuthorizationRequest();
                await verifier.sessionManager.set(session);
                const authRequestBody: CreateOfferResponse = {state:session.uuid, requestUri, checkUri};
                debug("returning ", authRequestBody);
                return response.send(authRequestBody)
            }
        } catch (e) {
            return sendErrorResponse(response, 500, 'Could not create authorization request', e);
        }
    });
}
  