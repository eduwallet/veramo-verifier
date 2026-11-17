import Debug from 'debug';
import { Request, Response } from 'express'
import { sendErrorResponse } from '../sendErrorResponse';
import { Verifier } from 'verifier/Verifier';
import { AuthorizationResponse } from 'types/authresponse';
import { RPStatus } from 'verifier/RP';
import { addResponseCode, isAcceptedResult, PresentationDuringIssuanceState, randomValue } from 'verifier/PresentationDuringIssuance';

const debug = Debug("verifier:receiveResponse");

export function receiveResponse(verifier:Verifier, responsePath:string) {
    verifier.router!.post(
        responsePath,
        async (request: Request<AuthorizationResponse>, response: Response) => {
            try {
                debug("receiving auth response", verifier.name, request.params);
                const state = request.params.state;
                const session = await verifier.sessionManager.get(state!);
                if (session.data.status != RPStatus.RETRIEVED) {
                    debug('no state for this response');
                    return sendErrorResponse(response, 404, 'No authorization request could be found');
                }

                // set when the request was created for presentation during issuance
                const pdi:PresentationDuringIssuanceState|undefined = session.data.presentationDuringIssuance;

                try {
                    // https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html#section-5.6
                    // "When supplied as the response_type parameter in an Authorization Request, a successful response MUST include the vp_token parameter."
                    const rp = await verifier.getRPForSession(session);
                    // for presentation during issuance we wait for the verification, because the wallet only gets
                    // the session value if the verification succeeded
                    await rp.processResponse(request.body.state, request.body as AuthorizationResponse, !!pdi);
                    debug("parsing results in ", session.data.result);
                }
                catch (e) {
                    console.log(e);
                }

                // https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html#section-8.2
                // the response is a JSON object with status 200
                const body:{[x:string]:string} = {};
                if (pdi) {
                    if (!isAcceptedResult(session.data.result)) {
                        return sendErrorResponse(response, 400, {
                            error: 'invalid_request',
                            error_description: 'The presentation could not be verified'
                        });
                    }
                    pdi.session = randomValue();
                    body.presentation_during_issuance_session = pdi.session;
                    if (pdi.redirectUri) {
                        pdi.responseCode = randomValue();
                        body.redirect_uri = addResponseCode(pdi.redirectUri, pdi.responseCode);
                    }
                    session.data.presentationDuringIssuance = pdi;
                    await verifier.sessionManager.set(session);
                }
                return response.status(200).json(body);
            } catch (e) {
                return sendErrorResponse(response, 500, 'Could not process response', e);
            }
        }
    );
}