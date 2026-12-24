/*
 * Host vectors for ResolvedAddresses: the physical pair, the SoC classification
 * and the image->direct-map translation. No Android headers are needed;
 * init_for_soc takes the SoC family explicitly and the classifier takes the
 * property values directly.
 */

#include "kernel/target.h"
#include "memory/address_space.h"
#include "profile/model.h"

#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <string>

namespace {
    using ghostlock::memory::ResolvedAddresses;
    using ghostlock::memory::SocFamily;
    using ghostlock::memory::classify_soc_properties;

    ghostlock::profile::kernel_offsets make_transport(uint64_t init_cred,
                                                      std::optional<uint64_t> phys_load,
                                                      std::optional<uint64_t> phys_offset,
                                                      const char *uname = "test") {
        ghostlock::profile::kernel_offsets values{};
        values.uname_r = uname;
        values.offsets.init_cred = init_cred;
        values.misc.kernel_phys_load = phys_load;
        values.misc.kernel_phys_offset = phys_offset;
        return values;
    }

    void assert_refused(ResolvedAddresses &addresses,
                        const ghostlock::profile::TargetProfile &profile,
                        SocFamily family) {
        errno = 0;
        assert(addresses.init_for_soc(&profile, family) == -1);
        assert(errno == EINVAL);
    }
}

int main() {
    using ghostlock::kernel::KIMAGE_TEXT_BASE;
    using ghostlock::kernel::P0_KERNEL_PHYS_LOAD;
    using ghostlock::kernel::P0_PAGE_OFFSET;
    using ghostlock::kernel::P0_PHYS_OFFSET;
    using ghostlock::kernel::QC_GKI_6_12_PHYS_LOAD;

    const uint64_t off = 0x237a0e8; /* e.g. selinux_enforcing */
    const uint64_t image = KIMAGE_TEXT_BASE + off;

    /* Explicit Qualcomm markers only; everything else is Unknown. */
    assert(classify_soc_properties("QTI", "SM8475", "taro") == SocFamily::Qcom);
    assert(classify_soc_properties("Qualcomm", "SM8650", "sun") == SocFamily::Qcom);
    assert(classify_soc_properties("", "SM8475", "") == SocFamily::Qcom);
    assert(classify_soc_properties("", "", "sdm845") == SocFamily::Qcom);
    assert(classify_soc_properties("Mediatek", "MT6897", "mt6897") == SocFamily::Mtk);
    assert(classify_soc_properties("", "MT6897", "") == SocFamily::Mtk);
    assert(classify_soc_properties("Google", "Tensor G4", "") == SocFamily::Google);
    assert(classify_soc_properties("Google", "GS201", "") == SocFamily::Google);
    assert(classify_soc_properties("Xring", "O1", "") == SocFamily::Xring);
    assert(classify_soc_properties("Unisoc", "T606", "ums9230") == SocFamily::Unknown);
    assert(classify_soc_properties("Samsung", "Exynos 2400", "") == SocFamily::Unknown);
    assert(classify_soc_properties("", "", "") == SocFamily::Unknown);

    /* MTK6893 (moto): image phys 0x40080000, DRAM base 0x40000000. Both halves
     * come from the profile and the translation resolves. */
    {
        const auto transport = make_transport(0x1000, 0x40080000ULL, 0x40000000ULL);
        ghostlock::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Mtk) == 0);
        assert(addresses.phys_offset == 0x40000000ULL);
        const uintptr_t alias = addresses.data_alias(image);
        assert(alias == (static_cast<uintptr_t>(0x80000ULL + off) | P0_PAGE_OFFSET));
        assert(alias != 0);
    }

    /* Without the offset MediaTek is refused (the compiled P0 default is not a
     * witness: the fleet uses 0x40000000 and 0x80000000). */
    {
        const auto transport = make_transport(0x1000, 0x40080000ULL, std::nullopt);
        ghostlock::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert_refused(addresses, profile, SocFamily::Mtk);
    }

    /* The issue #50 Unisoc pair: both halves explicit, aliases resolve. */
    {
        const auto transport = make_transport(0x1000, 0x80080000ULL, 0x80000000ULL);
        ghostlock::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Unknown) == 0);
        assert(addresses.phys_load() == 0x80080000ULL);
        assert(addresses.phys_offset == 0x80000000ULL);
        assert(addresses.data_alias(image) ==
               (static_cast<uintptr_t>(0x80000ULL + off) | P0_PAGE_OFFSET));
    }

    /* Every non-Qualcomm family fails closed on either missing half: no
     * compiled physical default applies. */
    for (const SocFamily family : {SocFamily::Mtk, SocFamily::Google,
                                   SocFamily::Xring, SocFamily::Unknown}) {
        for (const auto &pair : {std::pair<std::optional<uint64_t>, std::optional<uint64_t>>{
                                         std::nullopt, std::nullopt},
                                 {0x80080000ULL, std::nullopt},
                                 {std::nullopt, 0x80000000ULL}}) {
            const auto transport = make_transport(0x1000, pair.first, pair.second);
            ghostlock::profile::TargetProfile profile(transport);
            ResolvedAddresses addresses;
            assert_refused(addresses, profile, family);
        }
    }

    /* Qualcomm keeps the compiled defaults for every null half. */
    {
        const auto transport = make_transport(0x1000, std::nullopt, std::nullopt);
        ghostlock::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Qcom) == 0);
        assert(addresses.phys_load() == P0_KERNEL_PHYS_LOAD);
        assert(addresses.phys_offset == P0_PHYS_OFFSET);
    }

    /* Qualcomm with an explicit load and null offset (the bundled LOADNULL
     * shape) still resolves the P0 DRAM base. */
    {
        const auto transport = make_transport(0x1000, 0xa8000000ULL, std::nullopt);
        ghostlock::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Qcom) == 0);
        assert(addresses.phys_load() == 0xa8000000ULL);
        assert(addresses.phys_offset == P0_PHYS_OFFSET);
    }

    /* The runtime physical slide (the F956B ABL misalignment) shifts every
     * direct-map alias by the recovered delta; the default (0) is unchanged. */
    {
        const auto transport = make_transport(0x1000, 0xa8000000ULL, 0x80000000ULL);
        ghostlock::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Qcom) == 0);
        assert(addresses.runtime_phys_slide() == 0);
        assert(addresses.runtime_text_slide() == 0);
        assert(!addresses.has_runtime_slide());
        assert(addresses.data_alias(image) ==
               (static_cast<uintptr_t>(0x28000000ULL + off) | P0_PAGE_OFFSET));
        addresses.set_runtime_slide(0x1f0000ULL, 0x40000000ULL | 0x1f0000ULL);
        assert(addresses.has_runtime_slide());
        assert(addresses.runtime_phys_slide() == 0x1f0000ULL);
        assert(addresses.runtime_text_slide() == (0x40000000ULL | 0x1f0000ULL));
        assert(addresses.data_alias(image) ==
               (static_cast<uintptr_t>(0x28000000ULL + 0x1f0000ULL + off) |
                P0_PAGE_OFFSET));
    }

    /* Qualcomm 6.12 without a load keeps its version-specific default. */
    {
        const auto transport = make_transport(0x1000, std::nullopt, std::nullopt,
                                              "6.12.23-android16-5-test");
        ghostlock::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Qcom) == 0);
        assert(addresses.phys_load() == QC_GKI_6_12_PHYS_LOAD);
        assert(addresses.phys_offset == P0_PHYS_OFFSET);
    }

    std::puts("address_space_test: ok");
    return 0;
}
