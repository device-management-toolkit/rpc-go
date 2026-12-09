/*********************************************************************
 * Copyright (c) Intel Corporation 2026
 * SPDX-License-Identifier: Apache-2.0
 **********************************************************************/

package amt_test

import (
	"errors"
	"testing"

	mock "github.com/device-management-toolkit/rpc-go/v2/internal/mocks"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/amt"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/mkhi"
	"github.com/device-management-toolkit/rpc-go/v2/pkg/upid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestTEPVoucher(t *testing.T) {
	errHECI := errors.New("heci timeout")

	voucherState := func(status upid.TEPOwnershipStatus) *upid.TEPVoucherState {
		return &upid.TEPVoucherState{Context: upid.TEPOwnershipContext{OwnershipStatus: status, HashAlgorithm: upid.TEPHashSHA384}}
	}

	tests := []struct {
		name        string
		version     string
		expect      func(m *mock.MockInterface)
		wantVoucher bool
		wantErr     error
	}{
		{name: "CSME older than TEP", version: "16.1.35"},
		{name: "version does not parse", version: "Version"},
		{
			name:    "firmware capabilities unreadable",
			version: "21.0.10",
			expect: func(m *mock.MockInterface) {
				m.EXPECT().GetFWCapabilities().Return(mkhi.FWCapabilities(0), errHECI)
			},
			wantErr: errHECI,
		},
		{
			name:    "TEP not in firmware capabilities",
			version: "21.0.10",
			expect: func(m *mock.MockInterface) {
				m.EXPECT().GetFWCapabilities().Return(mkhi.FWCapabilities(0), nil)
			},
		},
		{
			name:    "no voucher installed",
			version: "21.0.10",
			expect: func(m *mock.MockInterface) {
				m.EXPECT().GetFWCapabilities().Return(mkhi.FWCapsTEP, nil)
				m.EXPECT().TEPGetVoucherStateByFeature(upid.TEPFeatureAMT).Return(nil, upid.ErrTEPInvalidVoucher)
			},
		},
		{
			name:    "voucher state unreadable",
			version: "21.0.10",
			expect: func(m *mock.MockInterface) {
				m.EXPECT().GetFWCapabilities().Return(mkhi.FWCapsTEP, nil)
				m.EXPECT().TEPGetVoucherStateByFeature(upid.TEPFeatureAMT).Return(nil, errHECI)
			},
			wantErr: errHECI,
		},
		{
			name:    "voucher only requested",
			version: "21.0.10",
			expect: func(m *mock.MockInterface) {
				m.EXPECT().GetFWCapabilities().Return(mkhi.FWCapsTEP, nil)
				m.EXPECT().TEPGetVoucherStateByFeature(upid.TEPFeatureAMT).Return(voucherState(upid.TEPOwnershipRequested), nil)
			},
		},
		{
			name:    "active voucher",
			version: "21.0.10",
			expect: func(m *mock.MockInterface) {
				m.EXPECT().GetFWCapabilities().Return(mkhi.FWCapsTEP, nil)
				m.EXPECT().TEPGetVoucherStateByFeature(upid.TEPFeatureAMT).Return(voucherState(upid.TEPOwnershipActive), nil)
			},
			wantVoucher: true,
		},
		{
			name:    "expired voucher",
			version: "21.0.10",
			expect: func(m *mock.MockInterface) {
				m.EXPECT().GetFWCapabilities().Return(mkhi.FWCapsTEP, nil)
				m.EXPECT().TEPGetVoucherStateByFeature(upid.TEPFeatureAMT).Return(voucherState(upid.TEPOwnershipExpired), nil)
			},
			wantVoucher: true,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			// Cases without expectations must make no HECI calls.
			mockAMT := mock.NewMockInterface(gomock.NewController(t))
			if tt.expect != nil {
				tt.expect(mockAMT)
			}

			voucher, err := amt.TEPVoucher(mockAMT, tt.version, upid.TEPFeatureAMT)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				assert.Nil(t, voucher)

				return
			}

			require.NoError(t, err)

			if !tt.wantVoucher {
				assert.Nil(t, voucher)

				return
			}

			require.NotNil(t, voucher)
			assert.Equal(t, upid.TEPHashSHA384, voucher.HashAlgorithm)
		})
	}
}
