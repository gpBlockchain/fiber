// #[cfg(not(target_arch = "wasm32"))]
// use crate::watchtower::WatchtowerStore;
use crate::fiber::{
    channel::{ChannelCommand, ChannelCommandWithId, RemoveTlcCommand},
    network::{
        CapturedInboundFiberMessage, DeliverCapturedFiberMessagesCommand, FiberMessageIntercept,
        RawChannelMessageKind, ReleaseHeldOutboundFiberMessagesCommand,
        SendRawChannelMessageCommand,
    },
    types::{FiberChannelMessage, FiberMessage},
    FiberActorCommand, FiberActorMessage, FiberActorRef, NetworkActorMessage,
};
use crate::rpc::utils::rpc_error;
use ckb_sdk::util::blake160;
use ckb_types::core::TransactionView;
use ckb_types::prelude::{Entity, Unpack};
use fiber_json_types::serde_utils::{Hash256 as JsonHash256, U64Hex};
use fiber_types::{
    AddTlcCommand, Hash256, HashAlgorithm, RemoveTlcFulfill, TlcErr, TlcErrPacket, TlcErrorCode,
    NO_SHARED_SECRET,
};
#[cfg(not(target_arch = "wasm32"))]
use jsonrpsee::proc_macros::rpc;
use jsonrpsee::types::ErrorObjectOwned;
#[cfg(not(target_arch = "wasm32"))]
use jsonrpsee::Extensions;
use musig2::BinaryEncoding;
use serde::{Deserialize, Serialize};
use serde_with::serde_as;

use ractor::call;
use std::str::FromStr;
use std::{collections::HashMap, sync::Arc};

use ractor::{call_t, ActorRef};
use tokio::sync::RwLock;

use crate::{
    ckb::CkbChainMessage, fiber::network::DEFAULT_CHAIN_ACTOR_TIMEOUT, handle_actor_call,
    log_and_error,
};

pub use fiber_json_types::{
    AddTlcParams, AddTlcResult, CapturedFiberMessage, CheckChannelShutdownParams,
    CommitmentSignedParams, DeliverCapturedFiberMessagesParams, DeliverCapturedFiberMessagesResult,
    ReleaseHeldOutboundFiberMessagesParams, ReleaseHeldOutboundFiberMessagesResult,
    RemoveTlcParams, RemoveTlcReason, SendRawChannelMessageParams, SendRawChannelMessageResult,
    SetFiberMessageInterceptParams, SignExternalFundingTxParams, SignExternalFundingTxResult,
    SubmitCommitmentTransactionParams, SubmitCommitmentTransactionResult,
    TakeCapturedFiberMessagesResult,
};


/// Parameters for listing cached signed commitment transactions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListCommitmentTransactionsParams {
    /// Channel ID whose cached transactions should be returned.
    pub channel_id: JsonHash256,
}

/// Metadata identifying a cached transaction accepted from the peer.
#[serde_as]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitmentTransactionMetadata {
    /// Commitment number accepted by `submit_commitment_transaction`.
    #[serde_as(as = "U64Hex")]
    pub commitment_number: u64,
    /// Hash of the exact cached transaction used by `submit_commitment_transaction`.
    pub tx_hash: JsonHash256,
}

/// A snapshot of this process's cached signed commitments for one channel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListCommitmentTransactionsResult {
    /// Cached transactions, ordered by ascending commitment number.
    pub transactions: Vec<CommitmentTransactionMetadata>,
}

/// RPC module for development purposes, this module is not intended to be used in production.
/// This module will be disabled in release build.
#[cfg(not(target_arch = "wasm32"))]
#[rpc(server)]
trait DevRpc {
    /// Sends a commitment_signed message to the peer.
    #[method(name = "commitment_signed")]
    async fn commitment_signed(
        &self,
        params: CommitmentSignedParams,
    ) -> Result<(), ErrorObjectOwned>;

    /// Adds a TLC to a channel.
    #[method(name = "add_tlc")]
    async fn add_tlc(&self, params: AddTlcParams) -> Result<AddTlcResult, ErrorObjectOwned>;

    /// Removes a TLC from a channel.
    #[method(name = "remove_tlc")]
    async fn remove_tlc(&self, params: RemoveTlcParams) -> Result<(), ErrorObjectOwned>;

    /// Submit a commitment transaction to the chain
    #[method(name = "list_commitment_transactions")]
    async fn list_commitment_transactions(
        &self,
        params: ListCommitmentTransactionsParams,
    ) -> Result<ListCommitmentTransactionsResult, ErrorObjectOwned>;

    #[method(name = "submit_commitment_transaction")]
    async fn submit_commitment_transaction(
        &self,
        params: SubmitCommitmentTransactionParams,
    ) -> Result<SubmitCommitmentTransactionResult, ErrorObjectOwned>;

    /// Manually trigger CheckShutdownTx on a channel.
    ///
    /// A tenant Biscuit routes this to the hosted tenant Fiber; other
    /// callers hit the public host node.
    #[method(name = "check_channel_shutdown", with_extensions)]
    async fn check_channel_shutdown(
        &self,
        params: CheckChannelShutdownParams,
    ) -> Result<(), ErrorObjectOwned>;

    /// Sign an external funding transaction with a provided private key.
    ///
    /// This is a development-only RPC that signs an unsigned funding transaction
    /// (returned from `open_channel_with_external_funding`) using the provided private key.
    /// The signed transaction can then be submitted via `submit_signed_funding_tx`.
    #[method(name = "sign_external_funding_tx")]
    async fn sign_external_funding_tx(
        &self,
        params: SignExternalFundingTxParams,
    ) -> Result<SignExternalFundingTxResult, ErrorObjectOwned>;

    /// Intercept Fiber channel messages on this node so a test client can act as a
    /// malicious or faulty peer.
    #[method(name = "set_fiber_message_intercept")]
    async fn set_fiber_message_intercept(
        &self,
        params: SetFiberMessageInterceptParams,
    ) -> Result<(), ErrorObjectOwned>;

    /// Drain inbound Fiber messages captured by `set_fiber_message_intercept`.
    #[method(name = "take_captured_fiber_messages")]
    async fn take_captured_fiber_messages(
        &self,
    ) -> Result<TakeCapturedFiberMessagesResult, ErrorObjectOwned>;

    /// Deliver previously captured inbound messages to the local channel actor and
    /// return the delivered message payloads.
    #[method(name = "deliver_captured_fiber_messages")]
    async fn deliver_captured_fiber_messages(
        &self,
        params: DeliverCapturedFiberMessagesParams,
    ) -> Result<DeliverCapturedFiberMessagesResult, ErrorObjectOwned>;

    /// Drain outbound messages held by `outbound_hold_kinds` without sending them.
    #[method(name = "take_held_outbound_fiber_messages")]
    async fn take_held_outbound_fiber_messages(
        &self,
    ) -> Result<TakeCapturedFiberMessagesResult, ErrorObjectOwned>;

    /// Send previously held outbound messages to the peer.
    #[method(name = "release_held_outbound_fiber_messages")]
    async fn release_held_outbound_fiber_messages(
        &self,
        params: ReleaseHeldOutboundFiberMessagesParams,
    ) -> Result<ReleaseHeldOutboundFiberMessagesResult, ErrorObjectOwned>;

    /// Send a raw channel message bypassing the honest channel actor and outbound intercepts.
    #[method(name = "send_raw_channel_message")]
    async fn send_raw_channel_message(
        &self,
        params: SendRawChannelMessageParams,
    ) -> Result<SendRawChannelMessageResult, ErrorObjectOwned>;
}

/// Development-only RPC module.
///
/// Unlike the channel/payment/invoice modules this one holds no scoped backend:
/// its handlers run on the host's CKB and network handles by design (they are all
/// operator-only except `check_channel_shutdown`, which resolves the calling
/// tenant's actor before using it).
pub struct DevRpcServerImpl {
    ckb_rpc_url: String,
    ckb_chain_actor: ActorRef<CkbChainMessage>,
    network_actor: ActorRef<NetworkActorMessage>,
    commitment_txs: Arc<RwLock<HashMap<(Hash256, u64), TransactionView>>>,
    #[cfg(not(target_arch = "wasm32"))]
    lsp_actor: crate::rpc::tenant::LspActorHandle,
}

impl DevRpcServerImpl {
    pub fn new(
        ckb_rpc_url: String,
        ckb_chain_actor: ActorRef<CkbChainMessage>,
        network_actor: ActorRef<NetworkActorMessage>,
        commitment_txs: Arc<RwLock<HashMap<(Hash256, u64), TransactionView>>>,
    ) -> Self {
        Self {
            ckb_rpc_url,
            ckb_chain_actor,
            network_actor,
            commitment_txs,
            #[cfg(not(target_arch = "wasm32"))]
            lsp_actor: None,
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_lsp_actor(mut self, lsp_actor: crate::rpc::tenant::LspActorHandle) -> Self {
        self.lsp_actor = lsp_actor;
        self
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[async_trait::async_trait]
impl DevRpcServer for DevRpcServerImpl {
    /// Sends a commitment_signed message to the peer.
    async fn commitment_signed(
        &self,
        params: CommitmentSignedParams,
    ) -> Result<(), ErrorObjectOwned> {
        self.commitment_signed(params).await
    }

    /// Adds a TLC to a channel.
    async fn add_tlc(&self, params: AddTlcParams) -> Result<AddTlcResult, ErrorObjectOwned> {
        self.add_tlc(params).await
    }

    /// Removes a TLC from a channel.
    async fn remove_tlc(&self, params: RemoveTlcParams) -> Result<(), ErrorObjectOwned> {
        self.remove_tlc(params).await
    }

    /// Submit a commitment transaction to the chain
    async fn list_commitment_transactions(
        &self,
        params: ListCommitmentTransactionsParams,
    ) -> Result<ListCommitmentTransactionsResult, ErrorObjectOwned> {
        self.list_commitment_transactions(params).await
    }

    async fn submit_commitment_transaction(
        &self,
        params: SubmitCommitmentTransactionParams,
    ) -> Result<SubmitCommitmentTransactionResult, ErrorObjectOwned> {
        self.submit_commitment_transaction(params).await
    }

    async fn check_channel_shutdown(
        &self,
        extensions: &Extensions,
        params: CheckChannelShutdownParams,
    ) -> Result<(), ErrorObjectOwned> {
        self.check_channel_shutdown(extensions, params).await
    }

    async fn sign_external_funding_tx(
        &self,
        params: SignExternalFundingTxParams,
    ) -> Result<SignExternalFundingTxResult, ErrorObjectOwned> {
        self.sign_external_funding_tx(params).await
    }

    async fn set_fiber_message_intercept(
        &self,
        params: SetFiberMessageInterceptParams,
    ) -> Result<(), ErrorObjectOwned> {
        self.set_fiber_message_intercept(params).await
    }

    async fn take_captured_fiber_messages(
        &self,
    ) -> Result<TakeCapturedFiberMessagesResult, ErrorObjectOwned> {
        self.take_captured_fiber_messages().await
    }

    async fn deliver_captured_fiber_messages(
        &self,
        params: DeliverCapturedFiberMessagesParams,
    ) -> Result<DeliverCapturedFiberMessagesResult, ErrorObjectOwned> {
        self.deliver_captured_fiber_messages(params).await
    }

    async fn take_held_outbound_fiber_messages(
        &self,
    ) -> Result<TakeCapturedFiberMessagesResult, ErrorObjectOwned> {
        self.take_held_outbound_fiber_messages().await
    }

    async fn release_held_outbound_fiber_messages(
        &self,
        params: ReleaseHeldOutboundFiberMessagesParams,
    ) -> Result<ReleaseHeldOutboundFiberMessagesResult, ErrorObjectOwned> {
        self.release_held_outbound_fiber_messages(params).await
    }

    async fn send_raw_channel_message(
        &self,
        params: SendRawChannelMessageParams,
    ) -> Result<SendRawChannelMessageResult, ErrorObjectOwned> {
        self.send_raw_channel_message(params).await
    }
}
impl DevRpcServerImpl {
    pub async fn commitment_signed(
        &self,
        params: CommitmentSignedParams,
    ) -> Result<(), ErrorObjectOwned> {
        let channel_id = params.channel_id.into();
        let message = |rpc_reply| {
            NetworkActorMessage::new_command(FiberActorCommand::ControlFiberChannel(
                ChannelCommandWithId {
                    channel_id,
                    command: ChannelCommand::CommitmentSigned(Some(rpc_reply)),
                },
            ))
        };
        handle_actor_call!(self.network_actor, message, params)
    }

    pub async fn add_tlc(&self, params: AddTlcParams) -> Result<AddTlcResult, ErrorObjectOwned> {
        let channel_id = params.channel_id.into();
        let payment_hash = params.payment_hash.into();
        let hash_algorithm = params
            .hash_algorithm
            .map(HashAlgorithm::from)
            .unwrap_or_default();

        let message = |rpc_reply| -> NetworkActorMessage {
            NetworkActorMessage::new_command(FiberActorCommand::ControlFiberChannel(
                ChannelCommandWithId {
                    channel_id,
                    command: ChannelCommand::AddTlc(
                        AddTlcCommand {
                            upstream_tlc_key: None,
                            amount: params.amount,
                            payment_hash,
                            attempt_id: None,
                            expiry: params.expiry,
                            hash_algorithm,
                            onion_packet: None,
                            shared_secret: NO_SHARED_SECRET,
                            is_trampoline_hop: false,
                            previous_tlc: None,
                        },
                        rpc_reply,
                    ),
                },
            ))
        };
        handle_actor_call!(self.network_actor, message, params).map(|response| AddTlcResult {
            tlc_id: response.tlc_id,
        })
    }

    pub async fn remove_tlc(&self, params: RemoveTlcParams) -> Result<(), ErrorObjectOwned> {
        let channel_id = params.channel_id.into();
        let err_code = match &params.reason {
            RemoveTlcReason::RemoveTlcFail { error_code } => {
                let Ok(err) = TlcErrorCode::from_str(error_code) else {
                    return log_and_error!(params, format!("invalid error code: {}", error_code));
                };
                Some(err)
            }
            _ => None,
        };
        let reason = match &params.reason {
            RemoveTlcReason::RemoveTlcFulfill { payment_preimage } => {
                let preimage = (*payment_preimage).into();
                crate::fiber::types::RemoveTlcReason::RemoveTlcFulfill(RemoveTlcFulfill {
                    payment_preimage: preimage,
                })
            }
            RemoveTlcReason::RemoveTlcFail { .. } => {
                // TODO: maybe we should remove this PRC or move add_tlc and remove_tlc to `test` module?
                crate::fiber::types::RemoveTlcReason::RemoveTlcFail(TlcErrPacket::new(
                    TlcErr::new(err_code.expect("expect error code")),
                    // TODO: use tlc id to look up the shared secret in the store
                    &NO_SHARED_SECRET,
                ))
            }
        };
        let message = |rpc_reply| -> NetworkActorMessage {
            NetworkActorMessage::new_command(FiberActorCommand::ControlFiberChannel(
                ChannelCommandWithId {
                    channel_id,
                    command: ChannelCommand::RemoveTlc(
                        RemoveTlcCommand {
                            id: params.tlc_id,
                            reason,
                        },
                        rpc_reply,
                    ),
                },
            ))
        };

        handle_actor_call!(self.network_actor, message, params)
    }

    /// Read the cached commitment metadata without altering channel or chain state.
    pub async fn list_commitment_transactions(
        &self,
        params: ListCommitmentTransactionsParams,
    ) -> Result<ListCommitmentTransactionsResult, ErrorObjectOwned> {
        let commitment_txs = self.commitment_txs.read().await;
        Ok(ListCommitmentTransactionsResult {
            transactions: commitment_transaction_metadata(
                &commitment_txs,
                params.channel_id.into(),
            ),
        })
    }

    pub async fn submit_commitment_transaction(
        &self,
        params: SubmitCommitmentTransactionParams,
    ) -> Result<SubmitCommitmentTransactionResult, ErrorObjectOwned> {
        let channel_id = params.channel_id.into();
        if let Some(tx) = self
            .commitment_txs
            .read()
            .await
            .get(&(channel_id, params.commitment_number))
        {
            if let Err(err) = call_t!(
                &self.ckb_chain_actor,
                CkbChainMessage::SendTx,
                DEFAULT_CHAIN_ACTOR_TIMEOUT,
                tx.clone()
            )
            .unwrap()
            {
                Err(rpc_error(err.to_string()))
            } else {
                Ok(SubmitCommitmentTransactionResult {
                    tx_hash: JsonHash256(
                        tx.hash().as_slice().try_into().expect("Byte32 is 32 bytes"),
                    ),
                })
            }
        } else {
            Err(rpc_error("Commitment transaction not found".to_string()))
        }
    }

    pub async fn check_channel_shutdown(
        &self,
        #[cfg(not(target_arch = "wasm32"))] extensions: &Extensions,
        params: CheckChannelShutdownParams,
    ) -> Result<(), ErrorObjectOwned> {
        let channel_id = params.channel_id.into();
        #[cfg(not(target_arch = "wasm32"))]
        let tenant_context =
            crate::rpc::tenant::resolve_tenant_rpc_context(extensions, &self.lsp_actor).await?;
        #[cfg(not(target_arch = "wasm32"))]
        let actor = tenant_context
            .as_ref()
            .map(|context| context.fiber_actor.clone())
            .unwrap_or_else(|| FiberActorRef::from_network(&self.network_actor));
        #[cfg(target_arch = "wasm32")]
        let actor = FiberActorRef::from_network(&self.network_actor);
        let message = |rpc_reply| {
            FiberActorMessage::new_command(FiberActorCommand::CheckChannelShutdown(
                channel_id, rpc_reply,
            ))
        };

        let result = handle_actor_call!(actor, message, params);
        #[cfg(not(target_arch = "wasm32"))]
        drop(tenant_context);
        result
    }

    pub async fn sign_external_funding_tx(
        &self,
        params: SignExternalFundingTxParams,
    ) -> Result<SignExternalFundingTxResult, ErrorObjectOwned> {
        use ckb_sdk::{
            traits::{SecpCkbRawKeySigner, Signer},
            types::ScriptGroup,
            unlock::generate_message,
        };
        use ckb_types::{
            bytes::Bytes,
            packed::{self, WitnessArgs},
            prelude::{Builder, Entity, IntoTransactionView, Pack},
        };
        use secp256k1::SecretKey;
        use std::collections::hash_map::Entry;

        // Parse the private key
        let private_key_hex = params
            .private_key
            .strip_prefix("0x")
            .unwrap_or(&params.private_key);
        let private_key_bytes = hex::decode(private_key_hex)
            .map_err(|e| rpc_error(format!("invalid private key hex: {}", e)))?;
        if private_key_bytes.len() != 32 {
            return Err(rpc_error(format!(
                "invalid private key length: expected 32 bytes, got {}",
                private_key_bytes.len()
            )));
        }
        let secret_key = SecretKey::from_slice(&private_key_bytes)
            .map_err(|e| rpc_error(format!("invalid private key: {}", e)))?;

        // Convert the JSON transaction to a packed transaction
        let packed_tx: ckb_types::packed::Transaction = params.unsigned_funding_tx.clone().into();
        let tx_view = packed_tx.into_view();

        // Create signer for secp256k1 sighash
        let signer = SecpCkbRawKeySigner::new_with_secret_keys(vec![std::str::FromStr::from_str(
            hex::encode(secret_key.as_ref()).as_ref(),
        )
        .map_err(|e| rpc_error(format!("failed to create signer: {}", e)))?]);

        let pubkey_hash = blake160(
            secret_key
                .public_key(secp256k1::SECP256K1)
                .serialize()
                .as_ref(),
        );
        let ckb_client = crate::ckb::config::new_ckb_rpc_async_client(&self.ckb_rpc_url);

        // Resolve each input's previous output lock and keep only the secp sighash locks
        // owned by the provided private key. Inputs sharing the same lock script must be
        // signed as one script group.
        let mut signing_groups: Vec<ScriptGroup> = Vec::new();
        let mut group_index_by_lock: HashMap<Vec<u8>, usize> = HashMap::new();
        for (input_idx, input) in tx_view.inputs().into_iter().enumerate() {
            let previous_output = input.previous_output();
            let tx_hash: ckb_types::H256 = previous_output.tx_hash().unpack();
            let output_index: u32 = previous_output.index().unpack();
            let output_index = output_index as usize;
            let previous_tx = ckb_client
                .get_transaction(tx_hash.clone())
                .await
                .map_err(|e| rpc_error(format!("failed to fetch previous transaction: {}", e)))?;
            let previous_tx = previous_tx.and_then(|response| {
                response.transaction.map(|tx| match tx.inner {
                    ckb_jsonrpc_types::Either::Left(json) => {
                        let packed_tx: packed::Transaction = json.inner.into();
                        packed_tx.into_view()
                    }
                    ckb_jsonrpc_types::Either::Right(_) => {
                        panic!("bytes response format not used");
                    }
                })
            });
            let previous_tx = previous_tx.ok_or_else(|| {
                rpc_error(format!(
                    "previous transaction not found for input {}: {}",
                    input_idx, tx_hash
                ))
            })?;
            let previous_output = previous_tx.outputs().get(output_index).ok_or_else(|| {
                rpc_error(format!(
                    "previous output index {} out of bounds for input {}",
                    output_index, input_idx
                ))
            })?;
            let lock_script = previous_output.lock();
            if lock_script.args().raw_data().as_ref() != pubkey_hash.as_bytes() {
                continue;
            }

            let lock_script_key = lock_script.as_slice().to_vec();
            match group_index_by_lock.entry(lock_script_key) {
                Entry::Occupied(entry) => {
                    signing_groups[*entry.get()].input_indices.push(input_idx);
                }
                Entry::Vacant(entry) => {
                    let mut script_group = ScriptGroup::from_lock_script(&lock_script);
                    script_group.input_indices.push(input_idx);
                    let group_index = signing_groups.len();
                    signing_groups.push(script_group);
                    entry.insert(group_index);
                }
            }
        }

        if signing_groups.is_empty() {
            return Err(rpc_error(
                "no transaction inputs matched the provided private key".to_string(),
            ));
        }

        let mut witnesses: Vec<packed::Bytes> = tx_view.witnesses().into_iter().collect();
        for script_group in signing_groups {
            let input_idx = *script_group
                .input_indices
                .first()
                .expect("script group should contain at least one input");
            let zero_lock = Bytes::from(vec![0u8; 65]);
            let message = generate_message(&tx_view, &script_group, zero_lock)
                .map_err(|e| rpc_error(format!("failed to generate sighash message: {}", e)))?;

            let signature = signer
                .sign(pubkey_hash.as_bytes(), &message, true, &tx_view)
                .map_err(|e| rpc_error(format!("failed to sign message: {}", e)))?;

            while witnesses.len() <= input_idx {
                witnesses.push(Default::default());
            }

            let witness_data = witnesses[input_idx].raw_data();
            let witness: WitnessArgs = WitnessArgs::from_slice(&witness_data).unwrap_or_default();

            let updated_witness = witness.as_builder().lock(Some(signature).pack()).build();
            witnesses[input_idx] = updated_witness.as_bytes().pack();
        }

        // Build the signed transaction
        let signed_tx = tx_view
            .as_advanced_builder()
            .set_witnesses(witnesses)
            .build();

        // Convert back to JSON transaction
        let signed_funding_tx = ckb_jsonrpc_types::Transaction::from(signed_tx.data());

        Ok(SignExternalFundingTxResult { signed_funding_tx })
    }

    pub async fn set_fiber_message_intercept(
        &self,
        params: SetFiberMessageInterceptParams,
    ) -> Result<(), ErrorObjectOwned> {
        let intercept = FiberMessageIntercept {
            channel_id: params.channel_id.into(),
            suppress_outbound_revoke_and_ack: params.suppress_outbound_revoke_and_ack,
            capture_inbound: params.capture_inbound,
            inbound_capture_kinds: params.inbound_capture_kinds.clone(),
            inbound_drop_kinds: params.inbound_drop_kinds.clone(),
            outbound_drop_kinds: params.outbound_drop_kinds.clone(),
            outbound_hold_kinds: params.outbound_hold_kinds.clone(),
        };
        let message = |rpc_reply| {
            NetworkActorMessage::new_command(FiberActorCommand::SetFiberMessageIntercept(
                intercept, rpc_reply,
            ))
        };
        handle_actor_call!(self.network_actor, message, params)
    }

    pub async fn take_captured_fiber_messages(
        &self,
    ) -> Result<TakeCapturedFiberMessagesResult, ErrorObjectOwned> {
        let message = |rpc_reply| {
            NetworkActorMessage::new_command(FiberActorCommand::TakeCapturedFiberMessages(
                rpc_reply,
            ))
        };
        match call!(self.network_actor, message) {
            Ok(captured) => Ok(TakeCapturedFiberMessagesResult {
                messages: captured
                    .into_iter()
                    .map(captured_fiber_message_from)
                    .collect(),
            }),
            Err(e) => Err(rpc_error(e.to_string())),
        }
    }

    pub async fn deliver_captured_fiber_messages(
        &self,
        params: DeliverCapturedFiberMessagesParams,
    ) -> Result<DeliverCapturedFiberMessagesResult, ErrorObjectOwned> {
        let command = DeliverCapturedFiberMessagesCommand {
            count: params.count,
            kinds: params.kinds,
        };
        let message = |rpc_reply| {
            NetworkActorMessage::new_command(FiberActorCommand::DeliverCapturedFiberMessages(
                command, rpc_reply,
            ))
        };
        match call!(self.network_actor, message) {
            Ok(Ok(messages)) => Ok(DeliverCapturedFiberMessagesResult {
                delivered: messages.len() as u64,
                messages: messages
                    .into_iter()
                    .map(captured_fiber_message_from)
                    .collect(),
            }),
            Ok(Err(e)) => Err(rpc_error(e)),
            Err(e) => Err(rpc_error(e.to_string())),
        }
    }

    pub async fn take_held_outbound_fiber_messages(
        &self,
    ) -> Result<TakeCapturedFiberMessagesResult, ErrorObjectOwned> {
        let message = |rpc_reply| {
            NetworkActorMessage::new_command(FiberActorCommand::TakeHeldOutboundFiberMessages(
                rpc_reply,
            ))
        };
        match call!(self.network_actor, message) {
            Ok(held) => Ok(TakeCapturedFiberMessagesResult {
                messages: held
                    .into_iter()
                    .map(|message| {
                        captured_fiber_message_from(CapturedInboundFiberMessage {
                            peer: message.target,
                            message: message.message,
                        })
                    })
                    .collect(),
            }),
            Err(e) => Err(rpc_error(e.to_string())),
        }
    }

    pub async fn release_held_outbound_fiber_messages(
        &self,
        params: ReleaseHeldOutboundFiberMessagesParams,
    ) -> Result<ReleaseHeldOutboundFiberMessagesResult, ErrorObjectOwned> {
        let command = ReleaseHeldOutboundFiberMessagesCommand {
            count: params.count,
            kinds: params.kinds,
        };
        let message = |rpc_reply| {
            NetworkActorMessage::new_command(FiberActorCommand::ReleaseHeldOutboundFiberMessages(
                command, rpc_reply,
            ))
        };
        match call!(self.network_actor, message) {
            Ok(Ok(released)) => Ok(ReleaseHeldOutboundFiberMessagesResult { released }),
            Ok(Err(e)) => Err(rpc_error(e)),
            Err(e) => Err(rpc_error(e.to_string())),
        }
    }

    pub async fn send_raw_channel_message(
        &self,
        params: SendRawChannelMessageParams,
    ) -> Result<SendRawChannelMessageResult, ErrorObjectOwned> {
        let kind = match params.kind {
            fiber_json_types::RawChannelMessageKind::CommitmentSigned => {
                RawChannelMessageKind::CommitmentSigned
            }
            fiber_json_types::RawChannelMessageKind::TxUpdate => RawChannelMessageKind::TxUpdate,
            fiber_json_types::RawChannelMessageKind::TxAbort => RawChannelMessageKind::TxAbort,
            fiber_json_types::RawChannelMessageKind::AddTlc => RawChannelMessageKind::AddTlc,
            fiber_json_types::RawChannelMessageKind::RemoveTlc => RawChannelMessageKind::RemoveTlc,
        };
        let abort_message = params.abort_message.as_deref().map(|value| {
            if let Some(hex_str) = value
                .strip_prefix("0x")
                .or_else(|| value.strip_prefix("0X"))
            {
                hex::decode(hex_str).unwrap_or_else(|_| value.as_bytes().to_vec())
            } else {
                value.as_bytes().to_vec()
            }
        });
        let command = SendRawChannelMessageCommand {
            channel_id: params.channel_id.into(),
            kind,
            tx: params.tx.map(Into::into),
            abort_message,
            amount: params.amount,
            payment_hash: params.payment_hash.map(Into::into),
            expiry: params.expiry,
            tlc_id: params.tlc_id,
            remove_fail_error_code: params.remove_fail_error_code,
        };
        let message = |rpc_reply| {
            NetworkActorMessage::new_command(FiberActorCommand::SendRawChannelMessage(
                command, rpc_reply,
            ))
        };
        match call!(self.network_actor, message) {
            Ok(Ok(result)) => Ok(SendRawChannelMessageResult {
                funding_tx_partial_signature: result
                    .funding_tx_partial_signature
                    .map(|s| hex_0x(&s.serialize())),
                next_commitment_nonce: result
                    .next_commitment_nonce
                    .as_ref()
                    .map(|n| hex_0x(&n.to_bytes())),
            }),
            Ok(Err(e)) => Err(rpc_error(e)),
            Err(e) => Err(rpc_error(e.to_string())),
        }
    }
}

fn hex_0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn captured_fiber_message_from(captured: CapturedInboundFiberMessage) -> CapturedFiberMessage {
    let kind;
    let mut tx = None;
    let mut abort_message = None;
    let mut funding_tx_partial_signature = None;
    let mut closing_partial_signature = None;
    let mut next_commitment_nonce = None;
    let mut close_script = None;
    let mut fee_rate = None;
    let mut tlc_id = None;
    let mut payment_hash = None;
    let mut local_commitment_number = None;
    let mut remote_commitment_number = None;
    let channel_id = match &captured.message {
        FiberMessage::ChannelNormalOperation(message) => {
            Some(JsonHash256(message.get_channel_id().into()))
        }
        FiberMessage::ChannelInitializationV2(open) => Some(JsonHash256(open.channel_id.into())),
        _ => None,
    };
    match &captured.message {
        FiberMessage::ChannelNormalOperation(FiberChannelMessage::TxUpdate(update)) => {
            kind = "TxUpdate".to_string();
            tx = Some(ckb_jsonrpc_types::Transaction::from(update.tx.clone()));
        }
        FiberMessage::ChannelNormalOperation(FiberChannelMessage::TxAbort(abort)) => {
            kind = "TxAbort".to_string();
            abort_message = Some(String::from_utf8_lossy(&abort.message).into_owned());
        }
        FiberMessage::ChannelNormalOperation(FiberChannelMessage::CommitmentSignedV2(cs)) => {
            kind = "CommitmentSignedV2".to_string();
            funding_tx_partial_signature =
                Some(hex_0x(&cs.funding_tx_partial_signature.serialize()));
            next_commitment_nonce = Some(hex_0x(&cs.funding_nonce.to_bytes()));
        }
        FiberMessage::ChannelNormalOperation(FiberChannelMessage::ClosingSignedV2(cs)) => {
            kind = "ClosingSignedV2".to_string();
            closing_partial_signature = Some(hex_0x(&cs.partial_signature.serialize()));
        }
        FiberMessage::ChannelNormalOperation(FiberChannelMessage::ShutdownV2(shutdown)) => {
            kind = "ShutdownV2".to_string();
            close_script = Some(shutdown.close_script.clone().into());
            fee_rate = Some(shutdown.fee_rate);
        }
        FiberMessage::ChannelNormalOperation(FiberChannelMessage::AddTlc(add)) => {
            kind = "AddTlc".to_string();
            tlc_id = Some(add.tlc_id);
            payment_hash = Some(JsonHash256(add.payment_hash.into()));
        }
        FiberMessage::ChannelNormalOperation(FiberChannelMessage::RemoveTlc(remove)) => {
            kind = "RemoveTlc".to_string();
            tlc_id = Some(remove.tlc_id);
        }
        FiberMessage::ChannelNormalOperation(FiberChannelMessage::ReestablishChannelV2(reest)) => {
            kind = "ReestablishChannelV2".to_string();
            local_commitment_number = Some(reest.next_commitment_number);
            remote_commitment_number = Some(reest.next_ack_number);
        }
        FiberMessage::ChannelNormalOperation(other) => {
            kind = other.to_string();
        }
        FiberMessage::ChannelInitializationV2(_) => {
            kind = "OpenChannelV2".to_string();
        }
        FiberMessage::Init(_) => {
            kind = "Init".to_string();
        }
    }
    CapturedFiberMessage {
        peer_pubkey: captured.peer.into(),
        channel_id,
        kind,
        payload: hex_0x(captured.message.clone().to_molecule_bytes().as_ref()),
        tx,
        abort_message,
        funding_tx_partial_signature,
        closing_partial_signature,
        next_commitment_nonce,
        close_script,
        fee_rate,
        tlc_id,
        payment_hash,
        local_commitment_number,
        remote_commitment_number,
    }
}

/// Attack fixture: seed the process-local commitment cache from persisted channel
/// states. A node restarted in place otherwise loses the peer-signed commitment
/// it already holds, so `submit_commitment_transaction` could not publish it.
pub async fn seed_commitment_txs_from_store<S: crate::fiber::channel::ChannelActorStateStore>(
    store: &S,
    commitment_txs: &RwLock<HashMap<(Hash256, u64), TransactionView>>,
) -> usize {
    use ckb_types::prelude::IntoTransactionView;
    let mut seeded = 0usize;
    for (_peer, channel_id, _state) in store.get_channel_states(None) {
        let Some(state) = store.get_channel_actor_state(&channel_id) else {
            continue;
        };
        let Some(tx) = state.latest_commitment_transaction() else {
            continue;
        };
        let tx = tx.into_view();
        let Some(output) = tx.outputs().get(0) else {
            continue;
        };
        let lock_args = output.lock().args().raw_data();
        if lock_args.len() < 36 {
            continue;
        }
        let version = u64::from_be_bytes(
            lock_args[28..36]
                .try_into()
                .expect("8-byte commitment number"),
        );
        match crate::ckb::contracts::get_cell_deps(
            vec![crate::ckb::contracts::Contract::FundingLock],
            &output.type_().to_opt(),
        )
        .await
        {
            Ok(cell_deps) => {
                let tx = tx
                    .as_advanced_builder()
                    .set_cell_deps(cell_deps.into_iter().collect())
                    .build();
                commitment_txs
                    .write()
                    .await
                    .entry((channel_id, version))
                    .or_insert(tx);
                seeded += 1;
            }
            Err(err) => {
                tracing::error!(
                    "Failed to get cell deps for persisted commitment tx: {}",
                    err
                );
            }
        }
    }
    seeded
}

fn commitment_transaction_metadata(
    commitment_txs: &HashMap<(Hash256, u64), TransactionView>,
    channel_id: Hash256,
) -> Vec<CommitmentTransactionMetadata> {
    let mut transactions: Vec<_> = commitment_txs
        .iter()
        .filter(|((cached_channel_id, _), _)| *cached_channel_id == channel_id)
        .map(
            |((_, commitment_number), tx)| CommitmentTransactionMetadata {
                commitment_number: *commitment_number,
                tx_hash: JsonHash256(tx.hash().as_slice().try_into().expect("Byte32 is 32 bytes")),
            },
        )
        .collect();
    transactions.sort_unstable_by_key(|tx| tx.commitment_number);
    transactions
}
