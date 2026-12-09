use crate::public_key::PublicKey;
use crate::signature::Signature;
use leanvm_lean_xmss::Message;

/// One `(public key, message, signature)` triple, the input unit of `leanXMSS` verification and aggregation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedMessage {
    public_key: PublicKey,
    message: Message,
    signature: Signature,
}

impl SignedMessage {
    #[must_use]
    pub fn new(public_key: PublicKey, message: Message, signature: Signature) -> Self {
        Self {
            public_key,
            message,
            signature,
        }
    }

    #[must_use]
    pub fn verify(&self) -> bool {
        self.public_key.verify(&self.message, &self.signature)
    }

    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    #[must_use]
    pub fn message(&self) -> &Message {
        &self.message
    }

    #[must_use]
    pub fn signature(&self) -> &Signature {
        &self.signature
    }
}
