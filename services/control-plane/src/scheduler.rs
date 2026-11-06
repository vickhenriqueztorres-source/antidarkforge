use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Canal de versão de build da frota conforme §5.1 (60% `stable-N`, 30% `N-1`, 10% `N-2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FleetBuildChannel {
    #[serde(rename = "stable-N")]
    StableN,
    #[serde(rename = "N-1")]
    NMinus1,
    #[serde(rename = "N-2")]
    NMinus2,
}

impl FleetBuildChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            FleetBuildChannel::StableN => "stable-N",
            FleetBuildChannel::NMinus1 => "N-1",
            FleetBuildChannel::NMinus2 => "N-2",
        }
    }
}

/// Alocador estratificado de canais de build 60/30/10 (§5.1).
/// Em vez de sorteio aleatório independente (que estoura a variância em frotas pequenas),
/// divide as alocações em estratos balanceados de tamanho 10 contendo exatamente
/// 6 slots `stable-N`, 3 slots `N-1` e 1 slot `N-2`, permutados deterministicamente por estrato.
#[derive(Debug, Clone)]
pub struct StratifiedChannelScheduler {
    seed: u64,
    next_index: usize,
}

impl StratifiedChannelScheduler {
    const STRATUM_BASE: [FleetBuildChannel; 10] = [
        FleetBuildChannel::StableN,
        FleetBuildChannel::StableN,
        FleetBuildChannel::StableN,
        FleetBuildChannel::StableN,
        FleetBuildChannel::StableN,
        FleetBuildChannel::StableN,
        FleetBuildChannel::NMinus1,
        FleetBuildChannel::NMinus1,
        FleetBuildChannel::NMinus1,
        FleetBuildChannel::NMinus2,
    ];

    /// Cria um novo agendador estratificado 60/30/10.
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            next_index: 0,
        }
    }

    /// Gera a permutação determinística do estrato `stratum_id` mantendo as cotas exatas 6/3/1.
    fn stratum_permutation(&self, stratum_id: usize) -> [FleetBuildChannel; 10] {
        let mut slots = Self::STRATUM_BASE;
        let mut hasher = Sha256::new();
        hasher.update(self.seed.to_le_bytes());
        hasher.update((stratum_id as u64).to_le_bytes());
        let digest = hasher.finalize();

        // Embaralhamento Fisher-Yates determinístico dentro do estrato de 10 elementos
        for i in (1..10).rev() {
            let rand_byte = digest[i] as usize;
            let j = rand_byte % (i + 1);
            slots.swap(i, j);
        }
        slots
    }

    /// Aloca o próximo canal respeitando a amostragem estratificada 60/30/10.
    pub fn allocate_next(&mut self) -> FleetBuildChannel {
        let idx = self.next_index;
        self.next_index += 1;
        let stratum_id = idx / 10;
        let offset = idx % 10;
        let stratum = self.stratum_permutation(stratum_id);
        stratum[offset]
    }

    /// Aloca um lote de `count` canais usando amostragem estratificada.
    pub fn allocate_batch(&mut self, count: usize) -> Vec<FleetBuildChannel> {
        (0..count).map(|_| self.allocate_next()).collect()
    }
}
