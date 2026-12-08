//! Network and DAA rules pinned to the released node and miner.
pub const MINER_COMMIT: &str = "d1cf8b5d463a033d447b6ea3c458392801e80067";
pub const NODE_COMMIT: &str = "feeeaad8313c4947d9e8b72f1b1dd3414532af57";
pub const MAINNET_H15: u64 = 140_115_000;
pub const MAINNET_H16: u64 = 147_000_000;
pub const MAINNET_H17: u64 = 153_085_000;
pub const MAINNET_H18: u64 = 171_205_000;
pub const TESTNET_H15: u64 = 1;
pub const TESTNET_H18: u64 = 3_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Testnet,
    Simnet,
    Devnet,
}

impl Network {
    pub fn from_ffi(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::Mainnet),
            1 => Some(Self::Testnet),
            2 => Some(Self::Simnet),
            3 => Some(Self::Devnet),
            _ => None,
        }
    }

    fn gates(self) -> [u64; 4] {
        match self {
            Self::Mainnet => [MAINNET_H15, MAINNET_H16, MAINNET_H17, MAINNET_H18],
            Self::Testnet => [TESTNET_H15, 1, 1, TESTNET_H18],
            Self::Simnet | Self::Devnet => [u64::MAX; 4],
        }
    }

    pub fn h15(self) -> u64 { self.gates()[0] }
    pub fn trace_active(self, daa: u64) -> bool { active(self.h15(), daa) }
    pub fn attention_active(self, daa: u64) -> bool { self.trace_active(daa) }
    pub fn h18_active(self, daa: u64) -> bool { active(self.gates()[3], daa) }
    pub fn block_task_active(self, _daa: u64) -> bool { false }
}

fn active(gate: u64, daa: u64) -> bool {
    gate != u64::MAX && daa >= gate
}

pub const H15: u32 = 1;
pub const ATTENTION: u32 = 2;
pub const BLOCK_TASK: u32 = 4;
pub const H16: u32 = 8;
pub const H17: u32 = 16;
pub const H18: u32 = 32;
pub const INVALID_NETWORK: u32 = u32::MAX;

#[no_mangle]
pub extern "C" fn nexus_protocol_flags(network: u32, daa: u64) -> u32 {
    let Some(net) = Network::from_ffi(network) else { return INVALID_NETWORK; };
    let [_, h16, h17, _] = net.gates();
    (u32::from(net.trace_active(daa)) * H15)
        | (u32::from(net.attention_active(daa)) * ATTENTION)
        | (u32::from(net.block_task_active(daa)) * BLOCK_TASK)
        | (u32::from(active(h16, daa)) * H16)
        | (u32::from(active(h17, daa)) * H17)
        | (u32::from(net.h18_active(daa)) * H18)
}

pub const H18_PAD_TILES: [u64; 8] =
    [2_345_984, 1_465_344, 1_019_904, 4_113_408, 1_979_392, 11_763_712, 2_916_352, 9_437_184];
pub const H18_TIER_REWARD_BPS: [u64; 8] = [4_500, 6_000, 7_500, 8_500, 9_500, 25_000, 28_000, 54_000];

pub const BLOCK_VERSION: u16 = 1;
pub const H18_INFERENCE_REWARD_MINIMUMS: [u64; 8] =
    [50_000_000, 100_000_000, 150_000_000, 200_000_000, 250_000_000, 275_000_000, 300_000_000, 400_000_000];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct H18TierRules {
    pub pad_tiles: u64,
    pub reward_bps: u64,
    pub minimum_inference_reward: u64,
}

/// H18 rules for a tier of the lineup selected by the accepting block's DAA.
pub fn h18_tier_rules(network: Network, daa: u64, tier: u8) -> Option<H18TierRules> {
    let tier = usize::from(tier);
    if !network.h18_active(daa) || tier >= H18_PAD_TILES.len() {
        return None;
    }
    Some(H18TierRules {
        pad_tiles: H18_PAD_TILES[tier],
        reward_bps: H18_TIER_REWARD_BPS[tier],
        minimum_inference_reward: H18_INFERENCE_REWARD_MINIMUMS[tier],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h18_tier_rules_follow_activation_and_reject_invalid_tiers() {
        for (network, gate) in [(Network::Mainnet, MAINNET_H18), (Network::Testnet, TESTNET_H18)] {
            assert_eq!(h18_tier_rules(network, gate - 1, 0), None);
            assert_eq!(h18_tier_rules(network, gate, 7), Some(H18TierRules {
                pad_tiles: 9_437_184, reward_bps: 54_000, minimum_inference_reward: 400_000_000,
            }));
            assert_eq!(h18_tier_rules(network, gate + 1, 0), Some(H18TierRules {
                pad_tiles: 2_345_984, reward_bps: 4_500, minimum_inference_reward: 50_000_000,
            }));
            assert_eq!(h18_tier_rules(network, gate + 1, 8), None);
        }
        assert_eq!(h18_tier_rules(Network::Simnet, u64::MAX, 0), None);
        assert_eq!(h18_tier_rules(Network::Devnet, u64::MAX, 0), None);
    }

    #[test]
    fn exact_official_network_boundaries_and_disabled_gates() {
        let early = H15 | ATTENTION;
        let pre = early | H16 | H17;
        for (net, gate, before, after) in [
            (0, MAINNET_H15, 0, early),
            (0, MAINNET_H16, early, early | H16),
            (0, MAINNET_H17, early | H16, pre),
            (0, MAINNET_H18, pre, pre | H18),
            (1, TESTNET_H15, 0, pre),
            (1, TESTNET_H18, pre, pre | H18),
        ] {
            assert_eq!(nexus_protocol_flags(net, gate - 1), before);
            assert_eq!(nexus_protocol_flags(net, gate), after);
            assert_eq!(nexus_protocol_flags(net, gate + 1), after);
        }
        for daa in [0, TESTNET_H18, MAINNET_H18, u64::MAX] {
            assert_eq!(nexus_protocol_flags(2, daa), 0);
            assert_eq!(nexus_protocol_flags(3, daa), 0);
            assert_eq!(nexus_protocol_flags(4, daa), INVALID_NETWORK);
        }
    }
}
