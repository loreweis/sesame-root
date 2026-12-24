#ifndef GHOSTLOCK_ADDRESS_SPACE_H
#define GHOSTLOCK_ADDRESS_SPACE_H

#include "profile/model.h"
#include "kernel/target_constants.hpp"
#include <optional>
#include <string_view>

#include <cstdint>

namespace ghostlock::memory {
    enum class SocFamily : int32_t {
        Qcom = 0,
        Mtk,
        Xring,
        Google,
        /* No recognised vendor marker: no compiled physical default applies. */
        Unknown,
    };

    /* Classifies one device's SoC properties. Only an explicit Qualcomm
     * marker earns the compiled Qualcomm physical defaults; an unrecognised
     * platform is Unknown and fails closed without a profile-supplied pair. */
    SocFamily classify_soc_properties(std::string_view manufacturer,
                                      std::string_view model,
                                      std::string_view board_platform);

    /* Addresses derived once from an immutable target profile and the device SoC.
 * This is the authoritative input for image-to-direct-map translation. */
    struct ResolvedAddresses {
        SocFamily soc;
        target::KernelAddress<target::PhysicalAddressDomain> kernel_phys_load;
        /* DRAM base (linear-map PHYS_OFFSET). Defaults to the compiled
         * P0_PHYS_OFFSET; a profile may override it via kernel_phys_offset. */
        uintptr_t phys_offset = 0;
        target::KernelAddress<target::ImageAddressDomain> init_cred_image;
        /* Runtime slide recovered before W1 (docs/analysis/phys-slide-oracle-plan.md):
         * `phys_slide` is the delta added to the profile's static physical load
         * (every direct-map alias), and `text_slide` is x23 (the full runtime
         * text displacement, including the low-21 physical misalignment). Both
         * default to 0: profiles without slide_leak keep their exact prior
         * behaviour. */
        uintptr_t phys_slide = 0;
        uintptr_t text_slide = 0;
        /* True once the pre-W1 leak committed the slide (an aligned boot's
         * slide is 0, so value-zero cannot mean "unknown"). */
        bool runtime_slide_set = false;

        void set_runtime_slide(uint64_t phys, uint64_t text) noexcept {
            phys_slide = static_cast<uintptr_t>(phys);
            text_slide = static_cast<uintptr_t>(text);
            /* Apply the physical correction to the load itself, so the
             * direct-map translation stays the exact prior code shape (the
             * route's inlined data_alias instruction counts are a gate). */
            kernel_phys_load = target::KernelAddress<target::PhysicalAddressDomain>(
                    kernel_phys_load.value() + phys_slide);
            runtime_slide_set = true;
        }

        [[nodiscard]] bool has_runtime_slide() const noexcept {
            return runtime_slide_set;
        }

        [[nodiscard]] uintptr_t runtime_phys_slide() const noexcept {
            return phys_slide;
        }

        [[nodiscard]] uintptr_t runtime_text_slide() const noexcept {
            return text_slide;
        }

        int32_t init(const ghostlock::profile::TargetProfile *profile);

        int32_t init_for_soc(const ghostlock::profile::TargetProfile *profile, SocFamily family);

        uintptr_t data_alias(uintptr_t image_addr) const;

        std::optional<target::KernelAddress<target::DirectMapAddressDomain> > data_alias_checked(
            target::KernelAddress<target::ImageAddressDomain> image_address) const noexcept;

        [[nodiscard]] uint64_t phys_load() const {
            return kernel_phys_load.value();
        }

        [[nodiscard]] uintptr_t init_cred_image_addr() const {
            return init_cred_image.value();
        }

        [[nodiscard]] const char *soc_name(const ghostlock::profile::TargetProfile *profile) const;
    };
} // namespace ghostlock::memory

#endif
