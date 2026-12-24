//! Physical-layout policy helpers: consume platform-agnostic image facts.
//!
//! Facts are gathered by [`crate::dtbo`], [`crate::vendor_boot`] and
//! [`crate::boot`]; this module decides what the Exynos platform rule makes
//! of them and what a missing physical pair still needs.

use crate::boot::ImageFacts;
use crate::dtbo::DtbFacts;
use crate::ikconfig::KernelConfig;
use crate::vendor_boot::VendorBootFacts;

/// The `phys_source` label for the Exynos S-Boot rule.
pub const EXYNOS_PHYS_SOURCE: &str = "vendor_boot DTB /memory + S-Boot rule";

/// True when the DTB `compatible` list identifies Samsung Exynos.
///
/// Vendor prefixes for other SoC families win: a Samsung MediaTek device
/// (Galaxy A16) carries `mediatek,MT6789` and must not become Exynos.
/// `samsung,s5e*` (Exynos 1480 `s5e8845`, Exynos 1380 `s5e8825`) and
/// `samsung,exynos*` are the Exynos identifiers; `samsung,armv8` is only a
/// weak Samsung ARM64 hint and is accepted only when no other SoC vendor
/// prefix is present.
pub fn dtb_hints_exynos(facts: &DtbFacts) -> bool {
    let compat: Vec<String> = facts
        .compatible
        .iter()
        .map(|item| item.to_ascii_lowercase())
        .collect();
    let other_vendor = compat.iter().any(|item| {
        item.starts_with("mediatek,")
            || item.starts_with("qcom,")
            || item.starts_with("google,")
            || item.starts_with("xring,")
    });
    if other_vendor {
        return false;
    }
    compat.iter().any(|item| {
        item.starts_with("samsung,s5e")
            || item.starts_with("samsung,exynos")
            || item.starts_with("samsung,armv8")
    })
}

/// True when the image's embedded config carries an Exynos platform symbol.
/// `CONFIG_ARCH_EXYNOS` alone is not decisive: the shared GKI config also sets
/// `ARCH_QCOM` and `ARCH_SUNXI`, so only the Samsung/Exynos platform entries
/// count.
pub fn config_hints_exynos(config: Option<&KernelConfig>) -> bool {
    let Some(config) = config else {
        return false;
    };
    config.text().lines().any(|line| {
        let line = line.trim();
        line == "CONFIG_PLATFORM_EXYNOS=y"
            || (line.starts_with("CONFIG_SOC_S5E") && line.ends_with("=y"))
    })
}

/// True when any available fact hints Exynos (used only to upgrade `unknown`).
pub fn facts_hint_exynos(
    vendor_boot: Option<&VendorBootFacts>,
    dtbo: Option<&DtbFacts>,
    config: Option<&KernelConfig>,
) -> bool {
    vendor_boot
        .and_then(|facts| facts.dtb.as_ref())
        .is_some_and(dtb_hints_exynos)
        || dtbo.is_some_and(dtb_hints_exynos)
        || config_hints_exynos(config)
}

/// Applies the accepted Exynos rule to the facts:
/// `offset = vendor_boot embedded DTB /memory base`,
/// `load = offset + arm64 Image text_offset`.
pub fn exynos_phys_from_facts(
    vendor_boot: &VendorBootFacts,
    image: &ImageFacts,
) -> std::result::Result<(u64, u64), String> {
    let base = vendor_boot
        .dtb
        .as_ref()
        .and_then(|dtb| dtb.memory_base)
        .ok_or_else(|| "vendor_boot has no embedded DTB /memory node".to_string())?;
    let text_offset = image
        .text_offset
        .ok_or_else(|| "kernel Image header text_offset is unavailable".to_string())?;
    let load = base
        .checked_add(text_offset)
        .ok_or_else(|| "Exynos load address overflows".to_string())?;
    if load < base || load - base != text_offset {
        return Err("Exynos load rule self-check failed".to_string());
    }
    Ok((load, base))
}

/// Sidecar images the physical-pair gate may ask for, in order.
///
/// MediaTek asks `vendor_boot` then `dtbo`; Exynos asks `vendor_boot` only;
/// an unknown family asks `vendor_boot` once as the Exynos-capable fallback.
/// Qualcomm's calibration asks (`xbl_config`/`uefi`) are handled separately.
pub fn phys_sidecar_tokens(family: &str) -> &'static [&'static str] {
    match family {
        "mtk" => &["vendor_boot", "dtbo"],
        "exynos" | "unknown" => &["vendor_boot"],
        _ => &[],
    }
}

/// Reason tag for the physical-pair sidecar question.
pub fn sidecar_reason(family: &str) -> &'static str {
    if family == "exynos" {
        "phys_pair_exynos"
    } else {
        "phys_pair"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dtbo::{DtbFacts, testutil::build_fdt_with_compatible};

    fn facts(compatible: &[&str]) -> DtbFacts {
        let dtb = build_fdt_with_compatible(compatible, &[]);
        crate::dtbo::dtb_facts(&dtb).unwrap()
    }

    #[test]
    fn exynos_compatible_strings_are_case_insensitive() {
        assert!(dtb_hints_exynos(&facts(&["samsung,armv8", "samsung,s5e8845"])));
        assert!(dtb_hints_exynos(&facts(&["SAMSUNG,A55X_EUR_OPEN", "SAMSUNG,S5E8845"])));
        assert!(dtb_hints_exynos(&facts(&["samsung,exynos5433"])));
        assert!(dtb_hints_exynos(&facts(&["samsung,armv8"])));
    }

    #[test]
    fn other_vendor_prefixes_win_over_the_samsung_hint() {
        assert!(!dtb_hints_exynos(&facts(&["mediatek,MT6789", "samsung,armv8"])));
        assert!(!dtb_hints_exynos(&facts(&["qcom,canoe"])));
        assert!(!dtb_hints_exynos(&facts(&["google,zumapro"])));
    }

    #[test]
    fn sidecar_tokens_are_platform_specific() {
        assert_eq!(phys_sidecar_tokens("exynos"), &["vendor_boot"]);
        assert_eq!(phys_sidecar_tokens("unknown"), &["vendor_boot"]);
        assert_eq!(phys_sidecar_tokens("mtk"), &["vendor_boot", "dtbo"]);
        assert!(phys_sidecar_tokens("qcom").is_empty());
    }

    #[test]
    fn config_hint_needs_the_platform_symbol_not_arch_exynos_alone() {
        let arch_only = KernelConfig::from_text_for_tests("CONFIG_ARCH_EXYNOS=y\nCONFIG_ARCH_QCOM=y\n");
        assert!(!config_hints_exynos(Some(&arch_only)));
        let platform = KernelConfig::from_text_for_tests(
            "CONFIG_ARCH_QCOM=y\nCONFIG_PLATFORM_EXYNOS=y\n",
        );
        assert!(config_hints_exynos(Some(&platform)));
        let soc = KernelConfig::from_text_for_tests("CONFIG_SOC_S5E8845=y\n");
        assert!(config_hints_exynos(Some(&soc)));
        assert!(!config_hints_exynos(None));
    }

    #[test]
    fn exynos_rule_uses_the_dtb_memory_and_image_text_offset() {
        use crate::boot::ImageFacts;
        use crate::vendor_boot::{VendorBootFacts, VendorBootHeaderFacts};
        let vb = VendorBootFacts {
            header: VendorBootHeaderFacts {
                header_version: 4,
                page_size: 2048,
                header_size: 2128,
                kernel_addr: 0x1000_8000,
                ramdisk_addr: 0x1000_0000,
                vendor_ramdisk_size: 0,
                dtb_size: 0,
                dtb_addr: 0,
                cmdline: None,
            },
            dtb: Some(DtbFacts {
                compatible: vec!["samsung,armv8".into(), "samsung,s5e8845".into()],
                memory_base: Some(0x8000_0000),
                memory_size: Some(0x8000_0000),
                bootargs: vec![],
            }),
            dtb_error: None,
        };
        let image = ImageFacts {
            text_offset: Some(0),
            image_size: None,
            flags: None,
            magic_ok: true,
        };
        assert_eq!(
            exynos_phys_from_facts(&vb, &image),
            Ok((0x8000_0000, 0x8000_0000))
        );
        let nonzero = ImageFacts {
            text_offset: Some(0x8000),
            ..image
        };
        assert_eq!(
            exynos_phys_from_facts(&vb, &nonzero),
            Ok((0x8000_8000, 0x8000_0000))
        );
        let no_memory = VendorBootFacts {
            dtb: Some(DtbFacts {
                compatible: vec!["samsung,armv8".into()],
                ..Default::default()
            }),
            ..vb.clone()
        };
        assert!(exynos_phys_from_facts(&no_memory, &image).is_err());
    }
}
