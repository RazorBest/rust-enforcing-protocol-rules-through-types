use crate::crypto::{FSChaCha20Poly1305, FSChaCha20Stream};

const HEADER_LEN: usize = 4;

pub struct ProtocolCipher {
    pub header_cipher: FSChaCha20Stream,
    pub payload_cipher: FSChaCha20Poly1305,
}

impl ProtocolCipher {
    pub fn get_new_header_decryptor(self) -> HeaderDecryptor {
        HeaderDecryptor::new(self)
    }
}

/// Used for decrypting a header of known size. Can't decrypt more than the established amount of
/// bytes
pub struct HeaderDecryptor {
    pub remaining_bytes: usize,
    parent_cipher: ProtocolCipher,
    // Dummy for internal state
    _acc: HeaderResult,
}

impl HeaderDecryptor {
    fn new(parent_cipher: ProtocolCipher) -> Self {
        Self {
            remaining_bytes: HEADER_LEN, 
            parent_cipher: parent_cipher,
            _acc: HeaderResult::new(),
        }
    }

    /// Decrypts the data and updates the internal state
    pub fn decrypt_part_inplace(&mut self, data: &mut [u8]) -> Result<(), String> {
        if data.len() > self.remaining_bytes {
            return Err("Buffer too big".to_string());
        }
        self.parent_cipher.header_cipher.decrypt_inplace(data);
        self.remaining_bytes -= data.len();

        self._acc.change_state(data);

        Ok(())
    }

    /// Tries to destroy this instance, returning back the owned cipher and the parsed result.
    /// Otherwise, it returns back the instance.
    pub fn try_end(self) -> Result<(ProtocolCipher, usize), Self> {
        if self.remaining_bytes > 0 {
            Err(self)
        } else {
            Ok((self.parent_cipher, self._acc.get_result()))
        }
    }
}

// Dummy
struct HeaderResult { }

impl HeaderResult {
    // Dummy
    fn new() -> Self { Self {} }
    // Dummy
    fn change_state(&mut self, _data: &[u8]) { }
    // Dummy
    fn get_result(self) -> usize { 0 }
}

pub enum ProtocolState {
    ReadingHeader(HeaderDecryptor),
    /// Reading a payload of length
    ReadingPayload(usize),
    // Possibly other states
    Invalid,
}

impl ProtocolState {
    fn take(&mut self) -> Self {
        use std::mem;
        mem::replace(self, Self::Invalid)
    }
}

pub struct Protocol {
    state: ProtocolState,
    cipher: Option<ProtocolCipher>,
}

impl Protocol {
    pub fn new(cipher: ProtocolCipher) -> Result<Self, String> {
        let header_decryptor = cipher.get_new_header_decryptor();

        Ok(Self {
            state: ProtocolState::ReadingHeader(header_decryptor),
            cipher: None,
        })
    }
    /// Receive data from remote and process it
    pub fn write(&mut self, data: &[u8]) -> Result<(), String> {
        let new_state = match self.state.take() {
            ProtocolState::ReadingHeader(mut header_decryptor) => {
                let mut data = data.to_vec();
                // Will fail if we decrypt too much, which is the desired behaviour
                header_decryptor.decrypt_part_inplace(&mut data)?;

                // TODO: Pass the decrypted data to some other part of the protocol
                
                match header_decryptor.try_end() {
                    Ok((parent_cipher, length)) => {
                        self.cipher = Some(parent_cipher);

                        ProtocolState::ReadingPayload(length)
                    }
                    Err(header_decryptor) => {
                        // We still need to read the header
                        ProtocolState::ReadingHeader(header_decryptor)
                    }
                }
            }
            ProtocolState::ReadingPayload(remaining) => {
                if data.len() != remaining {
                    return Err("Unexpected number of bytes".to_string())
                }

                // TODO: decrypt the data with self.cipher.payload_cipher
                // TODO: Update the protocol state with the data

                let header_decryptor = self.cipher.take().unwrap().get_new_header_decryptor();
                ProtocolState::ReadingHeader(header_decryptor)
            }
            _ => { panic!("Invalid state") }
        };

        self.state = new_state;

        Ok(())
    }
}
