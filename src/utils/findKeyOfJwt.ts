import { JWT } from "@muisit/simplejwt";
import { Factory, CryptoKey } from "@muisit/cryptokey";
import { resolveIdentifier, splitKid } from "./resolveIdentifier";

export async function findKeyOfJwt(jwt:JWT): Promise<CryptoKey | null>
{
    // this should return the key
    let ckey: CryptoKey | null = await jwt.findKey();
    if (ckey) {
        return ckey;
    }

    // if this fails for some reason, do the same thing here again, but now
    // also support controlled identifiers

    // if there is a kid in the header, see if it can be resolved. A kid like #0 is
    // relative to the issuer, which is handled by the iss/issuer claims below
    const kid = splitKid(jwt.header?.kid);
    if (kid.id) {
      ckey = await resolveIdentifier(kid.id, kid.keyRef);
    }

    // keys can be defined as a JWK entry
    if (!ckey && jwt.header?.jwk) {
      ckey = await Factory.createFromJWK(jwt.header.jwk);
    }

    // the iss claim in the header can be a resolvable did
    if (!ckey && jwt.header?.iss) {
      ckey = await resolveIdentifier(jwt.header.iss, kid.keyRef);
    }

    // the iss claim may reside in the payload
    if (!ckey && jwt.payload?.iss) {
      ckey = await resolveIdentifier(jwt.payload.iss, kid.keyRef);
    }

    // VCDM 2.0 credentials only have the issuer property, as a string or as an object with an id
    if (!ckey && jwt.payload?.issuer) {
      const issuer = typeof jwt.payload.issuer === 'string' ? jwt.payload.issuer : jwt.payload.issuer.id;
      ckey = await resolveIdentifier(issuer, kid.keyRef);
    }
    return ckey;
  }
