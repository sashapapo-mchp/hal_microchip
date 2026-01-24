/**
 * \file
 *
 * \brief SAM ICM
 *
 * Copyright (c) 2016-2018 Microchip Technology Inc. and its subsidiaries.
 *
 * \asf_license_start
 *
 * \page License
 *
 * Subject to your compliance with these terms, you may use Microchip
 * software and any derivatives exclusively with Microchip products.
 * It is your responsibility to comply with third party license terms applicable
 * to your use of third party software (including open source software) that
 * may accompany Microchip software.
 *
 * THIS SOFTWARE IS SUPPLIED BY MICROCHIP "AS IS". NO WARRANTIES,
 * WHETHER EXPRESS, IMPLIED OR STATUTORY, APPLY TO THIS SOFTWARE,
 * INCLUDING ANY IMPLIED WARRANTIES OF NON-INFRINGEMENT, MERCHANTABILITY,
 * AND FITNESS FOR A PARTICULAR PURPOSE. IN NO EVENT WILL MICROCHIP BE
 * LIABLE FOR ANY INDIRECT, SPECIAL, PUNITIVE, INCIDENTAL OR CONSEQUENTIAL
 * LOSS, DAMAGE, COST OR EXPENSE OF ANY KIND WHATSOEVER RELATED TO THE
 * SOFTWARE, HOWEVER CAUSED, EVEN IF MICROCHIP HAS BEEN ADVISED OF THE
 * POSSIBILITY OR THE DAMAGES ARE FORESEEABLE.  TO THE FULLEST EXTENT
 * ALLOWED BY LAW, MICROCHIP'S TOTAL LIABILITY ON ALL CLAIMS IN ANY WAY
 * RELATED TO THIS SOFTWARE WILL NOT EXCEED THE AMOUNT OF FEES, IF ANY,
 * THAT YOU HAVE PAID DIRECTLY TO MICROCHIP FOR THIS SOFTWARE.
 *
 * \asf_license_stop
 *
 */

#ifndef _HRI_ICM_H_INCLUDED_
#define _HRI_ICM_H_INCLUDED_

#ifdef __cplusplus
extern "C" {
#endif

#include <stdbool.h>

//#include <component/icm.h>

#if defined(ENABLE_ICM_CRITICAL_SECTIONS)
#define ICM_CRITICAL_SECTION_ENTER() CRITICAL_SECTION_ENTER()
#define ICM_CRITICAL_SECTION_LEAVE() CRITICAL_SECTION_LEAVE()
#else
#define ICM_CRITICAL_SECTION_ENTER()
#define ICM_CRITICAL_SECTION_LEAVE()
#endif

typedef uint32_t hri_icm_cfg_reg_t;
typedef uint32_t hri_icm_ctrl_reg_t;
typedef uint32_t hri_icm_dscr_reg_t;
typedef uint32_t hri_icm_hash_reg_t;
typedef uint32_t hri_icm_imr_reg_t;
typedef uint32_t hri_icm_isr_reg_t;
typedef uint32_t hri_icm_sr_reg_t;
typedef uint32_t hri_icm_uasr_reg_t;
typedef uint32_t hri_icm_uihval_reg_t;
typedef uint32_t hri_icmdescriptor_raddr_reg_t;
typedef uint32_t hri_icmdescriptor_rcfg_reg_t;
typedef uint32_t hri_icmdescriptor_rctrl_reg_t;
typedef uint32_t hri_icmdescriptor_rnext_reg_t;


static inline void hri_icm_write_CTRL_reg(const void *const hw, hri_icm_ctrl_reg_t data);

static inline void hri_icmdescriptor_set_RADDR_reg(const void *const hw, hri_icmdescriptor_raddr_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_descriptor_registers_t *)hw)->ICM_RADDR |= mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline hri_icmdescriptor_raddr_reg_t hri_icmdescriptor_get_RADDR_reg(const void *const             hw,
                                                                            hri_icmdescriptor_raddr_reg_t mask)
{
	uint32_t tmp;
	tmp = ((icm_descriptor_registers_t *)hw)->ICM_RADDR;
	tmp &= mask;
	return tmp;
};

static inline void hri_icmdescriptor_write_RADDR_reg(const void *const hw, hri_icmdescriptor_raddr_reg_t data)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_descriptor_registers_t *)hw)->ICM_RADDR = data;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline void hri_icmdescriptor_clear_RADDR_reg(const void *const hw, hri_icmdescriptor_raddr_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_descriptor_registers_t *)hw)->ICM_RADDR &= ~mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline void hri_icmdescriptor_toggle_RADDR_reg(const void *const hw, hri_icmdescriptor_raddr_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_descriptor_registers_t *)hw)->ICM_RADDR ^= mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline hri_icmdescriptor_raddr_reg_t hri_icmdescriptor_read_RADDR_reg(const void *const hw)
{
	return ((icm_descriptor_registers_t *)hw)->ICM_RADDR;
};

static inline void hri_icmdescriptor_set_RCFG_reg(const void *const hw, hri_icmdescriptor_rcfg_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_descriptor_registers_t *)hw)->ICM_RCFG |= mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline hri_icmdescriptor_rcfg_reg_t hri_icmdescriptor_get_RCFG_reg(const void *const            hw,
                                                                          hri_icmdescriptor_rcfg_reg_t mask)
{
	uint32_t tmp;
	tmp = ((icm_descriptor_registers_t *)hw)->ICM_RCFG;
	tmp &= mask;
	return tmp;
};

static inline void hri_icmdescriptor_write_RCFG_reg(const void *const hw, hri_icmdescriptor_rcfg_reg_t data)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_descriptor_registers_t *)hw)->ICM_RCFG = data;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline void hri_icmdescriptor_clear_RCFG_reg(const void *const hw, hri_icmdescriptor_rcfg_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_descriptor_registers_t *)hw)->ICM_RCFG &= ~mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline void hri_icmdescriptor_toggle_RCFG_reg(const void *const hw, hri_icmdescriptor_rcfg_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_descriptor_registers_t *)hw)->ICM_RCFG ^= mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline hri_icmdescriptor_rcfg_reg_t hri_icmdescriptor_read_RCFG_reg(const void *const hw)
{
	return ((icm_descriptor_registers_t *)hw)->ICM_RCFG;
};

static inline void hri_icmdescriptor_set_RCTRL_reg(const void *const hw, hri_icmdescriptor_rctrl_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_descriptor_registers_t *)hw)->ICM_RCTRL |= mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline hri_icmdescriptor_rctrl_reg_t hri_icmdescriptor_get_RCTRL_reg(const void *const             hw,
                                                                            hri_icmdescriptor_rctrl_reg_t mask)
{
	uint32_t tmp;
	tmp = ((icm_descriptor_registers_t *)hw)->ICM_RCTRL;
	tmp &= mask;
	return tmp;
};

static inline void hri_icmdescriptor_write_RCTRL_reg(const void *const hw, hri_icmdescriptor_rctrl_reg_t data)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_descriptor_registers_t *)hw)->ICM_RCTRL = data;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline void hri_icmdescriptor_clear_RCTRL_reg(const void *const hw, hri_icmdescriptor_rctrl_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_descriptor_registers_t *)hw)->ICM_RCTRL &= ~mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline void hri_icmdescriptor_toggle_RCTRL_reg(const void *const hw, hri_icmdescriptor_rctrl_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_descriptor_registers_t *)hw)->ICM_RCTRL ^= mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline hri_icmdescriptor_rctrl_reg_t hri_icmdescriptor_read_RCTRL_reg(const void *const hw)
{
	return ((icm_descriptor_registers_t *)hw)->ICM_RCTRL;
};

static inline void hri_icmdescriptor_set_RNEXT_reg(const void *const hw, hri_icmdescriptor_rnext_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_descriptor_registers_t *)hw)->ICM_RNEXT |= mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline hri_icmdescriptor_rnext_reg_t hri_icmdescriptor_get_RNEXT_reg(const void *const             hw,
                                                                            hri_icmdescriptor_rnext_reg_t mask)
{
	uint32_t tmp;
	tmp = ((icm_descriptor_registers_t *)hw)->ICM_RNEXT;
	tmp &= mask;
	return tmp;
};

static inline void hri_icmdescriptor_write_RNEXT_reg(const void *const hw, hri_icmdescriptor_rnext_reg_t data)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_descriptor_registers_t *)hw)->ICM_RNEXT = data;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline void hri_icmdescriptor_clear_RNEXT_reg(const void *const hw, hri_icmdescriptor_rnext_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_descriptor_registers_t *)hw)->ICM_RNEXT &= ~mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline void hri_icmdescriptor_toggle_RNEXT_reg(const void *const hw, hri_icmdescriptor_rnext_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_descriptor_registers_t *)hw)->ICM_RNEXT ^= mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline hri_icmdescriptor_rnext_reg_t hri_icmdescriptor_read_RNEXT_reg(const void *const hw)
{
	return ((icm_descriptor_registers_t *)hw)->ICM_RNEXT;
};

static inline void hri_icm_set_IMR_URAD_bit(const void *const hw)
{
	((icm_registers_t *)hw)->ICM_IER = ICM_IMR_URAD_Msk;
};

static inline bool hri_icm_get_IMR_URAD_bit(const void *const hw)
{
	return (((icm_registers_t *)hw)->ICM_IMR & ICM_IMR_URAD_Msk) >> ICM_IMR_URAD_Pos;
};

static inline void hri_icm_write_IMR_URAD_bit(const void *const hw, bool value)
{
	if (value == 0x0) {
		((icm_registers_t *)hw)->ICM_IDR = ICM_IMR_URAD_Msk;
	} else {
		((icm_registers_t *)hw)->ICM_IER = ICM_IMR_URAD_Msk;
	}
};

static inline void hri_icm_clear_IMR_URAD_bit(const void *const hw)
{
	((icm_registers_t *)hw)->ICM_IDR = ICM_IMR_URAD_Msk;
};

static inline void hri_icm_set_IMR_RHC_bf(const void *const hw, hri_icm_imr_reg_t mask)
{
	((icm_registers_t *)hw)->ICM_IER = ICM_IMR_RHC(mask);
};

static inline hri_icm_imr_reg_t hri_icm_get_IMR_RHC_bf(const void *const hw, hri_icm_imr_reg_t mask)
{
	uint32_t tmp;
	tmp = ((icm_registers_t *)hw)->ICM_IMR;
	tmp = (tmp & ICM_IMR_RHC(mask)) >> ICM_IMR_RHC_Pos;
	return tmp;
};

static inline hri_icm_imr_reg_t hri_icm_read_IMR_RHC_bf(const void *const hw)
{
	uint32_t tmp;
	tmp = ((icm_registers_t *)hw)->ICM_IMR;
	tmp = (tmp & ICM_IMR_RHC_Msk) >> ICM_IMR_RHC_Pos;
	return tmp;
};

static inline void hri_icm_write_IMR_RHC_bf(const void *const hw, hri_icm_imr_reg_t data)
{
	((icm_registers_t *)hw)->ICM_IER = ICM_IMR_RHC(data);
	((icm_registers_t *)hw)->ICM_IDR = ~ICM_IMR_RHC(data);
};

static inline void hri_icm_clear_IMR_RHC_bf(const void *const hw, hri_icm_imr_reg_t mask)
{
	((icm_registers_t *)hw)->ICM_IDR = ICM_IMR_RHC(mask);
};

static inline void hri_icm_set_IMR_RDM_bf(const void *const hw, hri_icm_imr_reg_t mask)
{
	((icm_registers_t *)hw)->ICM_IER = ICM_IMR_RDM(mask);
};

static inline hri_icm_imr_reg_t hri_icm_get_IMR_RDM_bf(const void *const hw, hri_icm_imr_reg_t mask)
{
	uint32_t tmp;
	tmp = ((icm_registers_t *)hw)->ICM_IMR;
	tmp = (tmp & ICM_IMR_RDM(mask)) >> ICM_IMR_RDM_Pos;
	return tmp;
};

static inline hri_icm_imr_reg_t hri_icm_read_IMR_RDM_bf(const void *const hw)
{
	uint32_t tmp;
	tmp = ((icm_registers_t *)hw)->ICM_IMR;
	tmp = (tmp & ICM_IMR_RDM_Msk) >> ICM_IMR_RDM_Pos;
	return tmp;
};

static inline void hri_icm_write_IMR_RDM_bf(const void *const hw, hri_icm_imr_reg_t data)
{
	((icm_registers_t *)hw)->ICM_IER = ICM_IMR_RDM(data);
	((icm_registers_t *)hw)->ICM_IDR = ~ICM_IMR_RDM(data);
};

static inline void hri_icm_clear_IMR_RDM_bf(const void *const hw, hri_icm_imr_reg_t mask)
{
	((icm_registers_t *)hw)->ICM_IDR = ICM_IMR_RDM(mask);
};

static inline void hri_icm_set_IMR_RBE_bf(const void *const hw, hri_icm_imr_reg_t mask)
{
	((icm_registers_t *)hw)->ICM_IER = ICM_IMR_RBE(mask);
};

static inline hri_icm_imr_reg_t hri_icm_get_IMR_RBE_bf(const void *const hw, hri_icm_imr_reg_t mask)
{
	uint32_t tmp;
	tmp = ((icm_registers_t *)hw)->ICM_IMR;
	tmp = (tmp & ICM_IMR_RBE(mask)) >> ICM_IMR_RBE_Pos;
	return tmp;
};

static inline hri_icm_imr_reg_t hri_icm_read_IMR_RBE_bf(const void *const hw)
{
	uint32_t tmp;
	tmp = ((icm_registers_t *)hw)->ICM_IMR;
	tmp = (tmp & ICM_IMR_RBE_Msk) >> ICM_IMR_RBE_Pos;
	return tmp;
};

static inline void hri_icm_write_IMR_RBE_bf(const void *const hw, hri_icm_imr_reg_t data)
{
	((icm_registers_t *)hw)->ICM_IER = ICM_IMR_RBE(data);
	((icm_registers_t *)hw)->ICM_IDR = ~ICM_IMR_RBE(data);
};

static inline void hri_icm_clear_IMR_RBE_bf(const void *const hw, hri_icm_imr_reg_t mask)
{
	((icm_registers_t *)hw)->ICM_IDR = ICM_IMR_RBE(mask);
};

static inline void hri_icm_set_IMR_RWC_bf(const void *const hw, hri_icm_imr_reg_t mask)
{
	((icm_registers_t *)hw)->ICM_IER = ICM_IMR_RWC(mask);
};

static inline hri_icm_imr_reg_t hri_icm_get_IMR_RWC_bf(const void *const hw, hri_icm_imr_reg_t mask)
{
	uint32_t tmp;
	tmp = ((icm_registers_t *)hw)->ICM_IMR;
	tmp = (tmp & ICM_IMR_RWC(mask)) >> ICM_IMR_RWC_Pos;
	return tmp;
};

static inline hri_icm_imr_reg_t hri_icm_read_IMR_RWC_bf(const void *const hw)
{
	uint32_t tmp;
	tmp = ((icm_registers_t *)hw)->ICM_IMR;
	tmp = (tmp & ICM_IMR_RWC_Msk) >> ICM_IMR_RWC_Pos;
	return tmp;
};

static inline void hri_icm_write_IMR_RWC_bf(const void *const hw, hri_icm_imr_reg_t data)
{
	((icm_registers_t *)hw)->ICM_IER = ICM_IMR_RWC(data);
	((icm_registers_t *)hw)->ICM_IDR = ~ICM_IMR_RWC(data);
};

static inline void hri_icm_clear_IMR_RWC_bf(const void *const hw, hri_icm_imr_reg_t mask)
{
	((icm_registers_t *)hw)->ICM_IDR = ICM_IMR_RWC(mask);
};

static inline void hri_icm_set_IMR_REC_bf(const void *const hw, hri_icm_imr_reg_t mask)
{
	((icm_registers_t *)hw)->ICM_IER = ICM_IMR_REC(mask);
};

static inline hri_icm_imr_reg_t hri_icm_get_IMR_REC_bf(const void *const hw, hri_icm_imr_reg_t mask)
{
	uint32_t tmp;
	tmp = ((icm_registers_t *)hw)->ICM_IMR;
	tmp = (tmp & ICM_IMR_REC(mask)) >> ICM_IMR_REC_Pos;
	return tmp;
};

static inline hri_icm_imr_reg_t hri_icm_read_IMR_REC_bf(const void *const hw)
{
	uint32_t tmp;
	tmp = ((icm_registers_t *)hw)->ICM_IMR;
	tmp = (tmp & ICM_IMR_REC_Msk) >> ICM_IMR_REC_Pos;
	return tmp;
};

static inline void hri_icm_write_IMR_REC_bf(const void *const hw, hri_icm_imr_reg_t data)
{
	((icm_registers_t *)hw)->ICM_IER = ICM_IMR_REC(data);
	((icm_registers_t *)hw)->ICM_IDR = ~ICM_IMR_REC(data);
};

static inline void hri_icm_clear_IMR_REC_bf(const void *const hw, hri_icm_imr_reg_t mask)
{
	((icm_registers_t *)hw)->ICM_IDR = ICM_IMR_REC(mask);
};

static inline void hri_icm_set_IMR_RSU_bf(const void *const hw, hri_icm_imr_reg_t mask)
{
	((icm_registers_t *)hw)->ICM_IER = ICM_IMR_RSU(mask);
};

static inline hri_icm_imr_reg_t hri_icm_get_IMR_RSU_bf(const void *const hw, hri_icm_imr_reg_t mask)
{
	uint32_t tmp;
	tmp = ((icm_registers_t *)hw)->ICM_IMR;
	tmp = (tmp & ICM_IMR_RSU(mask)) >> ICM_IMR_RSU_Pos;
	return tmp;
};

static inline hri_icm_imr_reg_t hri_icm_read_IMR_RSU_bf(const void *const hw)
{
	uint32_t tmp;
	tmp = ((icm_registers_t *)hw)->ICM_IMR;
	tmp = (tmp & ICM_IMR_RSU_Msk) >> ICM_IMR_RSU_Pos;
	return tmp;
};

static inline void hri_icm_write_IMR_RSU_bf(const void *const hw, hri_icm_imr_reg_t data)
{
	((icm_registers_t *)hw)->ICM_IER = ICM_IMR_RSU(data);
	((icm_registers_t *)hw)->ICM_IDR = ~ICM_IMR_RSU(data);
};

static inline void hri_icm_clear_IMR_RSU_bf(const void *const hw, hri_icm_imr_reg_t mask)
{
	((icm_registers_t *)hw)->ICM_IDR = ICM_IMR_RSU(mask);
};

static inline void hri_icm_set_IMR_reg(const void *const hw, hri_icm_imr_reg_t mask)
{
	((icm_registers_t *)hw)->ICM_IER = mask;
};

static inline hri_icm_imr_reg_t hri_icm_get_IMR_reg(const void *const hw, hri_icm_imr_reg_t mask)
{
	uint32_t tmp;
	tmp = ((icm_registers_t *)hw)->ICM_IMR;
	tmp &= mask;
	return tmp;
};

static inline hri_icm_imr_reg_t hri_icm_read_IMR_reg(const void *const hw)
{
	return ((icm_registers_t *)hw)->ICM_IMR;
};

static inline void hri_icm_write_IMR_reg(const void *const hw, hri_icm_imr_reg_t data)
{
	((icm_registers_t *)hw)->ICM_IER = data;
	((icm_registers_t *)hw)->ICM_IDR = ~data;
};

static inline void hri_icm_clear_IMR_reg(const void *const hw, hri_icm_imr_reg_t mask)
{
	((icm_registers_t *)hw)->ICM_IDR = mask;
};

static inline bool hri_icm_get_SR_ENABLE_bit(const void *const hw)
{
	return (((icm_registers_t *)hw)->ICM_SR & ICM_SR_ENABLE_Msk) >> ICM_SR_ENABLE_Pos;
};

static inline hri_icm_sr_reg_t hri_icm_get_SR_RAWRMDIS_bf(const void *const hw, hri_icm_sr_reg_t mask)
{
	return (((icm_registers_t *)hw)->ICM_SR & ICM_SR_RAWRMDIS(mask)) >> ICM_SR_RAWRMDIS_Pos;
};

static inline hri_icm_sr_reg_t hri_icm_read_SR_RAWRMDIS_bf(const void *const hw)
{
	return (((icm_registers_t *)hw)->ICM_SR & ICM_SR_RAWRMDIS_Msk) >> ICM_SR_RAWRMDIS_Pos;
};

static inline hri_icm_sr_reg_t hri_icm_get_SR_RMDIS_bf(const void *const hw, hri_icm_sr_reg_t mask)
{
	return (((icm_registers_t *)hw)->ICM_SR & ICM_SR_RMDIS(mask)) >> ICM_SR_RMDIS_Pos;
};

static inline hri_icm_sr_reg_t hri_icm_read_SR_RMDIS_bf(const void *const hw)
{
	return (((icm_registers_t *)hw)->ICM_SR & ICM_SR_RMDIS_Msk) >> ICM_SR_RMDIS_Pos;
};

static inline hri_icm_sr_reg_t hri_icm_get_SR_reg(const void *const hw, hri_icm_sr_reg_t mask)
{
	uint32_t tmp;
	tmp = ((icm_registers_t *)hw)->ICM_SR;
	tmp &= mask;
	return tmp;
};

static inline hri_icm_sr_reg_t hri_icm_read_SR_reg(const void *const hw)
{
	return ((icm_registers_t *)hw)->ICM_SR;
};

static inline bool hri_icm_get_ISR_URAD_bit(const void *const hw)
{
	return (((icm_registers_t *)hw)->ICM_ISR & ICM_ISR_URAD_Msk) >> ICM_ISR_URAD_Pos;
};

static inline hri_icm_isr_reg_t hri_icm_get_ISR_RHC_bf(const void *const hw, hri_icm_isr_reg_t mask)
{
	return (((icm_registers_t *)hw)->ICM_ISR & ICM_ISR_RHC(mask)) >> ICM_ISR_RHC_Pos;
};

static inline hri_icm_isr_reg_t hri_icm_read_ISR_RHC_bf(const void *const hw)
{
	return (((icm_registers_t *)hw)->ICM_ISR & ICM_ISR_RHC_Msk) >> ICM_ISR_RHC_Pos;
};

static inline hri_icm_isr_reg_t hri_icm_get_ISR_RDM_bf(const void *const hw, hri_icm_isr_reg_t mask)
{
	return (((icm_registers_t *)hw)->ICM_ISR & ICM_ISR_RDM(mask)) >> ICM_ISR_RDM_Pos;
};

static inline hri_icm_isr_reg_t hri_icm_read_ISR_RDM_bf(const void *const hw)
{
	return (((icm_registers_t *)hw)->ICM_ISR & ICM_ISR_RDM_Msk) >> ICM_ISR_RDM_Pos;
};

static inline hri_icm_isr_reg_t hri_icm_get_ISR_RBE_bf(const void *const hw, hri_icm_isr_reg_t mask)
{
	return (((icm_registers_t *)hw)->ICM_ISR & ICM_ISR_RBE(mask)) >> ICM_ISR_RBE_Pos;
};

static inline hri_icm_isr_reg_t hri_icm_read_ISR_RBE_bf(const void *const hw)
{
	return (((icm_registers_t *)hw)->ICM_ISR & ICM_ISR_RBE_Msk) >> ICM_ISR_RBE_Pos;
};

static inline hri_icm_isr_reg_t hri_icm_get_ISR_RWC_bf(const void *const hw, hri_icm_isr_reg_t mask)
{
	return (((icm_registers_t *)hw)->ICM_ISR & ICM_ISR_RWC(mask)) >> ICM_ISR_RWC_Pos;
};

static inline hri_icm_isr_reg_t hri_icm_read_ISR_RWC_bf(const void *const hw)
{
	return (((icm_registers_t *)hw)->ICM_ISR & ICM_ISR_RWC_Msk) >> ICM_ISR_RWC_Pos;
};

static inline hri_icm_isr_reg_t hri_icm_get_ISR_REC_bf(const void *const hw, hri_icm_isr_reg_t mask)
{
	return (((icm_registers_t *)hw)->ICM_ISR & ICM_ISR_REC(mask)) >> ICM_ISR_REC_Pos;
};

static inline hri_icm_isr_reg_t hri_icm_read_ISR_REC_bf(const void *const hw)
{
	return (((icm_registers_t *)hw)->ICM_ISR & ICM_ISR_REC_Msk) >> ICM_ISR_REC_Pos;
};

static inline hri_icm_isr_reg_t hri_icm_get_ISR_RSU_bf(const void *const hw, hri_icm_isr_reg_t mask)
{
	return (((icm_registers_t *)hw)->ICM_ISR & ICM_ISR_RSU(mask)) >> ICM_ISR_RSU_Pos;
};

static inline hri_icm_isr_reg_t hri_icm_read_ISR_RSU_bf(const void *const hw)
{
	return (((icm_registers_t *)hw)->ICM_ISR & ICM_ISR_RSU_Msk) >> ICM_ISR_RSU_Pos;
};

static inline hri_icm_isr_reg_t hri_icm_get_ISR_reg(const void *const hw, hri_icm_isr_reg_t mask)
{
	uint32_t tmp;
	tmp = ((icm_registers_t *)hw)->ICM_ISR;
	tmp &= mask;
	return tmp;
};

static inline hri_icm_isr_reg_t hri_icm_read_ISR_reg(const void *const hw)
{
	return ((icm_registers_t *)hw)->ICM_ISR;
};

static inline hri_icm_uasr_reg_t hri_icm_get_UASR_URAT_bf(const void *const hw, hri_icm_uasr_reg_t mask)
{
	return (((icm_registers_t *)hw)->ICM_UASR & ICM_UASR_URAT(mask)) >> ICM_UASR_URAT_Pos;
};

static inline hri_icm_uasr_reg_t hri_icm_read_UASR_URAT_bf(const void *const hw)
{
	return (((icm_registers_t *)hw)->ICM_UASR & ICM_UASR_URAT_Msk) >> ICM_UASR_URAT_Pos;
};

static inline hri_icm_uasr_reg_t hri_icm_get_UASR_reg(const void *const hw, hri_icm_uasr_reg_t mask)
{
	uint32_t tmp;
	tmp = ((icm_registers_t *)hw)->ICM_UASR;
	tmp &= mask;
	return tmp;
};

static inline hri_icm_uasr_reg_t hri_icm_read_UASR_reg(const void *const hw)
{
	return ((icm_registers_t *)hw)->ICM_UASR;
};

static inline void hri_icm_set_CFG_reg(const void *const hw, hri_icm_cfg_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_registers_t *)hw)->ICM_CFG |= mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline hri_icm_cfg_reg_t hri_icm_get_CFG_reg(const void *const hw, hri_icm_cfg_reg_t mask)
{
	uint32_t tmp;
	tmp = ((icm_registers_t *)hw)->ICM_CFG;
	tmp &= mask;
	return tmp;
};

static inline void hri_icm_write_CFG_reg(const void *const hw, hri_icm_cfg_reg_t data)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_registers_t *)hw)->ICM_CFG = data;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline void hri_icm_clear_CFG_reg(const void *const hw, hri_icm_cfg_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_registers_t *)hw)->ICM_CFG &= ~mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline void hri_icm_toggle_CFG_reg(const void *const hw, hri_icm_cfg_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_registers_t *)hw)->ICM_CFG ^= mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline hri_icm_cfg_reg_t hri_icm_read_CFG_reg(const void *const hw)
{
	return ((icm_registers_t *)hw)->ICM_CFG;
};

static inline void hri_icm_set_DSCR_reg(const void *const hw, hri_icm_dscr_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_registers_t *)hw)->ICM_DSCR |= mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline hri_icm_dscr_reg_t hri_icm_get_DSCR_reg(const void *const hw, hri_icm_dscr_reg_t mask)
{
	uint32_t tmp;
	tmp = ((icm_registers_t *)hw)->ICM_DSCR;
	tmp &= mask;
	return tmp;
};

static inline void hri_icm_write_DSCR_reg(const void *const hw, hri_icm_dscr_reg_t data)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_registers_t *)hw)->ICM_DSCR = data;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline void hri_icm_clear_DSCR_reg(const void *const hw, hri_icm_dscr_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_registers_t *)hw)->ICM_DSCR &= ~mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline void hri_icm_toggle_DSCR_reg(const void *const hw, hri_icm_dscr_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_registers_t *)hw)->ICM_DSCR ^= mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline hri_icm_dscr_reg_t hri_icm_read_DSCR_reg(const void *const hw)
{
	return ((icm_registers_t *)hw)->ICM_DSCR;
};

static inline void hri_icm_set_HASH_reg(const void *const hw, hri_icm_hash_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_registers_t *)hw)->ICM_HASH |= mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline hri_icm_hash_reg_t hri_icm_get_HASH_reg(const void *const hw, hri_icm_hash_reg_t mask)
{
	uint32_t tmp;
	tmp = ((icm_registers_t *)hw)->ICM_HASH;
	tmp &= mask;
	return tmp;
};

static inline void hri_icm_write_HASH_reg(const void *const hw, hri_icm_hash_reg_t data)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_registers_t *)hw)->ICM_HASH = data;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline void hri_icm_clear_HASH_reg(const void *const hw, hri_icm_hash_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_registers_t *)hw)->ICM_HASH &= ~mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline void hri_icm_toggle_HASH_reg(const void *const hw, hri_icm_hash_reg_t mask)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_registers_t *)hw)->ICM_HASH ^= mask;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline hri_icm_hash_reg_t hri_icm_read_HASH_reg(const void *const hw)
{
	return ((icm_registers_t *)hw)->ICM_HASH;
};

static inline void hri_icm_write_CTRL_reg(const void *const hw, hri_icm_ctrl_reg_t data)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_registers_t *)hw)->ICM_CTRL = data;
	ICM_CRITICAL_SECTION_LEAVE();
};

static inline void hri_icm_write_UIHVAL_reg(const void *const hw, uint8_t index, hri_icm_uihval_reg_t data)
{
	ICM_CRITICAL_SECTION_ENTER();
	((icm_registers_t *)hw)->ICM_UIHVAL[index] = data;
	ICM_CRITICAL_SECTION_LEAVE();
};

#ifdef __cplusplus
}
#endif

#endif /* _HRI_ICM_INCLUDED */

