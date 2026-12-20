import { X } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import {
  type BlockedSlot,
  type Booking,
  type Court,
  HOURS,
} from '../types';
import {
  formatDisplayDate,
  formatExactDateTime,
  formatHourRange,
  getTodayISO,
} from '../lib/validation';

/* ---------- Receipt Inspector Modal ---------- */
interface InspectorModalProps {
  booking: Booking | null;
  busy: boolean;
  onApprove: (booking: Booking) => void;
  onReject: (booking: Booking) => void;
  onClose: () => void;
}

export function InspectorModal({
  booking,
  busy,
  onApprove,
  onReject,
  onClose,
}: InspectorModalProps) {
  if (!booking) return null;

  return (
    <div
      className="fixed inset-0 z-50 bg-forest-950/75 backdrop-blur-sm flex items-center justify-center p-2.5 sm:p-4"
      onClick={() => {
        if (!busy) onClose();
      }}
    >
      <div
        className="bg-cream-50 border border-forest-800/15 rounded-2xl sm:rounded-3xl max-w-md w-full max-h-[90dvh] overflow-y-auto p-3.5 sm:p-6 shadow-float space-y-3 sm:space-y-4 animate-fade-in"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-2.5">
          <div className="min-w-0">
            <span className="font-mono text-[11px] sm:text-xs font-extrabold text-sage-600 block">
              {booking.id} · {booking.paymentMethod}
            </span>
            <h3 className="font-display font-bold text-base sm:text-xl text-forest-950 break-words">
              {booking.playerName} (₱{booking.total})
            </h3>
            <p className="text-[11px] sm:text-xs text-forest-800/75 tabular-nums">
              {booking.phone}
            </p>
            <p className="text-[10.5px] sm:text-[11px] font-semibold text-forest-800/65 tabular-nums">
              Booked {formatExactDateTime(booking.createdAt)}
            </p>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={() => {
              if (!busy) onClose();
            }}
            className="w-8 h-8 sm:w-9 sm:h-9 rounded-full bg-cream-200 hover:bg-cream-300 disabled:opacity-40 text-forest-950 flex items-center justify-center shrink-0 cursor-pointer"
            aria-label="Close inspector"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="bg-white border border-forest-800/10 rounded-2xl p-2 sm:p-3 text-center">
          {booking.receiptData ? (
            <img
              src={booking.receiptData}
              alt="Customer payment receipt"
              className="max-h-52 sm:max-h-72 mx-auto rounded-xl border border-forest-800/10 object-contain"
            />
          ) : (
            <div className="py-5 sm:py-6 text-xs font-bold text-forest-800/60">
              {booking.isWalkIn
                ? 'Walk-In Front Desk Payment (No screenshot required)'
                : 'No image receipt attached'}
            </div>
          )}
        </div>

        <div className="bg-white border border-forest-800/10 rounded-2xl p-3 sm:p-3.5 text-[11.5px] sm:text-xs text-forest-900 space-y-1 sm:space-y-1.5">
          <p>
            <strong>Play Date:</strong> {formatDisplayDate(booking.date)}
          </p>
          <p>
            <strong>Booked At:</strong> {formatExactDateTime(booking.createdAt)}
          </p>
          <p>
            <strong>Slots:</strong>{' '}
            {booking.slots.map((s) => `${s.courtName} (${formatHourRange(s.hour)})`).join(', ')}
          </p>
          <p>
            <strong>Email:</strong> {booking.email || 'None'}
          </p>
          <p>
            <strong>Notes:</strong> {booking.notes || 'None'}
          </p>
          <p>
            <strong>Status:</strong> {booking.status}
            {booking.stampAwarded ? ' · +1 Stamp Awarded' : ''}
          </p>
        </div>

        <div className="grid grid-cols-2 gap-2.5">
          <button
            type="button"
            disabled={busy || booking.status === 'Cancelled'}
            onClick={() => onReject(booking)}
            className="tap-target py-2.5 rounded-xl bg-clay-100 hover:bg-clay-500 hover:text-white disabled:opacity-50 text-clay-600 text-xs font-extrabold transition cursor-pointer"
          >
            Reject / Cancel
          </button>
          <button
            type="button"
            disabled={busy || booking.status === 'Confirmed'}
            onClick={() => onApprove(booking)}
            className="tap-target py-2.5 rounded-xl bg-forest-800 hover:bg-forest-900 disabled:opacity-50 text-cream-50 text-xs font-extrabold transition cursor-pointer"
          >
            Approve Payment
          </button>
        </div>
      </div>
    </div>
  );
}

/* ---------- Walk-In Booking Modal ---------- */
interface WalkInModalProps {
  open: boolean;
  courts: Court[];
  allBlocks: BlockedSlot[];
  allBookings: Booking[];
  onSaveWalkIn: (params: {
    playerName: string;
    date: string;
    court: Court;
    hour: number;
    method: string;
  }) => Promise<void>;
  onClose: () => void;
}

export function WalkInModal({
  open,
  courts,
  allBlocks,
  allBookings,
  onSaveWalkIn,
  onClose,
}: WalkInModalProps) {
  const [name, setName] = useState('');
  const [date, setDate] = useState(getTodayISO());
  const [courtId, setCourtId] = useState(courts[0]?.id || '');
  const [hour, setHour] = useState<number>(HOURS.includes(10) ? 10 : HOURS[0]);
  const [method, setMethod] = useState('Cash (Front Desk)');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const prevOpenRef = useRef(false);

  useEffect(() => {
    const justOpened = open && !prevOpenRef.current;
    prevOpenRef.current = open;
    if (!justOpened) return;
    setName('');
    setDate(getTodayISO());
    setCourtId(courts[0]?.id || '');
    setHour(HOURS.includes(10) ? 10 : HOURS[0]);
    setMethod('Cash (Front Desk)');
    setError(null);
  }, [open, courts]);

  useEffect(() => {
    if (open && courts.length > 0 && !courts.some((c) => c.id === courtId)) {
      setCourtId(courts[0].id);
    }
  }, [open, courts, courtId]);

  if (!open) return null;

  const resolvedCourtId = courts.some((c) => c.id === courtId) ? courtId : courts[0]?.id || '';

  const handleSubmit = async () => {
    setError(null);
    const court = courts.find((c) => c.id === resolvedCourtId);
    if (!name.trim() || !date || !court) {
      setError('Please enter player name, date, and court.');
      return;
    }
    if (!court.active) {
      setError(`${court.name} is currently closed.`);
      return;
    }
    const isBlocked = allBlocks.some(
      (b) => b.date === date && b.courtId === court.id && b.hour === hour,
    );
    if (isBlocked) {
      setError('That time slot is currently blocked for maintenance.');
      return;
    }
    const conflict = allBookings.find(
      (b) =>
        b.status !== 'Cancelled' &&
        b.date === date &&
        b.slots.some((s) => s.courtId === court.id && s.hour === hour),
    );
    if (conflict) {
      setError(`That slot is already ${conflict.status.toLowerCase()} by ${conflict.playerName}.`);
      return;
    }
    setSaving(true);
    try {
      await onSaveWalkIn({ playerName: name.trim(), date, court, hour, method });
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save walk-in booking.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-forest-950/65 backdrop-blur-sm flex items-center justify-center p-2.5 sm:p-4"
      onClick={() => {
        if (!saving) onClose();
      }}
    >
      <div
        className="bg-cream-50 border border-forest-800/15 rounded-2xl sm:rounded-3xl max-w-md w-full max-h-[90dvh] overflow-y-auto p-3.5 sm:p-6 shadow-float space-y-3 sm:space-y-4 animate-fade-in"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between gap-2">
          <h3 className="font-display font-bold text-base sm:text-lg text-forest-950">Add Walk-In Booking</h3>
          <button
            type="button"
            disabled={saving}
            onClick={() => {
              if (!saving) onClose();
            }}
            className="w-8 h-8 sm:w-9 sm:h-9 rounded-full bg-cream-200 hover:bg-cream-300 disabled:opacity-40 text-forest-950 flex items-center justify-center shrink-0 cursor-pointer"
            aria-label="Close walk-in modal"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="space-y-2.5 sm:space-y-3 text-xs">
          <div>
            <label className="block font-bold text-forest-900 mb-1">Player Name *</label>
            <input
              type="text"
              autoComplete="name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Marco Reyes"
              className="tap-target w-full bg-white border border-forest-800/15 rounded-xl px-3 py-2 sm:py-2.5 text-base sm:text-sm text-forest-950"
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <div>
              <label className="block font-bold text-forest-900 mb-1">Date *</label>
              <input
                type="date"
                value={date}
                onChange={(e) => setDate(e.target.value)}
                className="tap-target w-full bg-white border border-forest-800/15 rounded-xl px-3 py-2 sm:py-2.5 text-base sm:text-sm text-forest-950"
              />
            </div>
            <div>
              <label className="block font-bold text-forest-900 mb-1">Court *</label>
              <select
                value={resolvedCourtId}
                onChange={(e) => setCourtId(e.target.value)}
                className="tap-target w-full bg-white border border-forest-800/15 rounded-xl px-3 py-2.5 text-base sm:text-sm text-forest-950"
              >
                {courts.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name} (₱{c.rate})
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <div>
              <label className="block font-bold text-forest-900 mb-1">Time Slot *</label>
              <select
                value={hour}
                onChange={(e) => setHour(Number(e.target.value))}
                className="tap-target w-full bg-white border border-forest-800/15 rounded-xl px-3 py-2.5 text-base sm:text-sm text-forest-950"
              >
                {HOURS.map((h) => (
                  <option key={h} value={h}>
                    {formatHourRange(h)}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block font-bold text-forest-900 mb-1">Payment Method</label>
              <select
                value={method}
                onChange={(e) => setMethod(e.target.value)}
                className="tap-target w-full bg-white border border-forest-800/15 rounded-xl px-3 py-2.5 text-base sm:text-sm text-forest-950"
              >
                <option value="Cash (Front Desk)">Cash (Front Desk)</option>
                <option value="GCash (In-Person)">GCash (In-Person)</option>
                <option value="MariBank (In-Person)">MariBank (In-Person)</option>
              </select>
            </div>
          </div>
        </div>

        {error && (
          <p className="text-xs font-bold text-clay-600 bg-clay-100 px-3 py-2 rounded-xl">{error}</p>
        )}

        <div className="flex justify-end gap-2 pt-1">
          <button
            type="button"
            onClick={onClose}
            className="tap-target px-4 py-2 rounded-xl bg-cream-200 text-forest-950 text-xs font-extrabold cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={saving}
            onClick={handleSubmit}
            className="tap-target px-4 py-2 rounded-xl bg-forest-800 hover:bg-forest-900 disabled:opacity-60 text-cream-50 text-xs font-extrabold cursor-pointer"
          >
            {saving ? 'Saving...' : 'Confirm Walk-In'}
          </button>
        </div>
      </div>
    </div>
  );
}
