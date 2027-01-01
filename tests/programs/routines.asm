* Generic CPU16 routines for tests/run_program_tests.py.
*
* Each routine reads its inputs from IN.., leaves its results in OUT.., and
* starts at its own ORG, directly followed by its label (the test runner reads
* the entry points from those two lines). Expected results are in the runner.
* Rebuild routines.s19 with "run_program_tests.py --assemble" after any change.

IN      EQU     $4100
OUT     EQU     $4000

* ---- Subroutines used by the routines below ----

        ORG     $20000
CLOBBER:
        LDD     #$2222          ;destroys D
        STD     OUT+$20
        RTS

        ORG     $20040
DOUBLE:
        ASLD                    ;D in, D out
        RTS

        ORG     $20080
SAVES_D:
        PSHM    D               ;changes D, then restores it
        LDD     #$3333
        STD     OUT+$20
        PULM    D
        RTS

        ORG     $200C0
WORDARG:
        TSX                     ;PC and CCR are at 0,X to 3,X
        LDD     4,X             ;so the caller's last pushed word is at 4,X
        STD     OUT
        RTS

        ORG     $20100
BYTEARG:
        TSX
        LDAB    4,X             ;the caller's last pushed byte
        STAB    OUT
        RTS

        ORG     $20140
TWOARGS:
        TSX
        LDD     4,X             ;pushed last
        SUBD    6,X             ;pushed first
        STD     OUT
        RTS

        ORG     $20180
SKIPRET:
        AIS     #4              ;drop our return PC and CCR,
        RTS                     ;so this returns to the caller's caller

        ORG     $201C0
ADDCH:
        CLRA                    ;add the byte in B to the running sum
        ADDD    OUT
        STD     OUT
        RTS

        ORG     $20200
TICK:
        LDD     OUT             ;count the calls; destroys D
        ADDD    #1
        STD     OUT
        RTS

* ---- Control: no stack use ----

        ORG     $21000
COPY:
        LDD     IN
        STD     OUT
        RTS

        ORG     $21040
BRANCH:
        LDD     IN
        CPD     IN+2
        BCS     BR_LOW          ;unsigned D < memory
        LDD     IN+2
BR_LOW: STD     OUT             ;the smaller of the two
        RTS

        ORG     $21080
LOOP:
        LDAB    IN              ;OUT = 3 * IN, by repeated addition
        CLRA
        CLRE
LP_TOP: TSTB
        BEQ     LP_END
        ADDE    #3
        DECB
        BRA     LP_TOP
LP_END: STE     OUT
        RTS

* ---- Registers saved on the stack ----

        ORG     $21100
SAVE_D:
        LDD     IN
        PSHM    D
        LDD     #$1111
        STD     OUT+2
        PULM    D
        STD     OUT
        RTS

        ORG     $21140
SAVE_JSR:
        LDD     IN
        PSHM    D
        JSR     CLOBBER
        PULM    D
        STD     OUT
        RTS

        ORG     $21180
SAVE_LBSR:
        LDD     IN
        PSHM    D
        LBSR    CLOBBER
        PULM    D
        STD     OUT
        RTS

        ORG     $211C0
SAVE_LOCAL:
        LDD     IN
        PSHM    D
        AIS     #-6             ;room for locals
        JSR     CLOBBER
        JSR     CLOBBER
        AIS     #6
        PULM    D
        STD     OUT
        RTS

        ORG     $21200
SAVE_ALL:
        LDD     IN
        LDE     IN+2
        LDX     IN+4
        LDY     IN+6
        PSHM    D,E,X,Y
        JSR     CLOBBER
        CLRE
        LDX     #$1111
        LDY     #$2222
        PULM    D,E,X,Y
        STD     OUT
        STE     OUT+2
        STX     OUT+4
        STY     OUT+6
        RTS

        ORG     $21280
CALLEE_D:
        LDD     IN
        JSR     SAVES_D
        STD     OUT             ;SAVES_D kept D
        RTS

        ORG     $212C0
CALL_RET:
        LDD     IN
        JSR     DOUBLE
        STD     OUT
        RTS

        ORG     $21300
SAVE_K:
        LDX     #$0010
        LDAB    #2
        TBXK
        PSHM    K
        LDAB    #3
        TBXK
        PULM    K               ;XK is 2 again
        LDAA    IN
        STAA    0,X
        RTS

* ---- Order of a multiple-register push ----

        ORG     $21340
PSHM_DE:
        LDD     IN
        LDE     IN+2
        PSHM    D,E             ;D first, then E, so E is on top
        PULM    D               ;gets the word on top
        AIS     #2
        STD     OUT
        RTS

        ORG     $21380
PULM_DE:
        LDD     IN
        PSHM    D
        LDD     IN+2
        PSHM    D
        PULM    D,E             ;E is pulled first, then D
        STD     OUT
        STE     OUT+2
        RTS

* ---- Byte pushes and pulls ----

        ORG     $21400
BYTE_A:
        LDAA    IN
        PSHA
        CLRA
        STAA    OUT+1
        PULA
        STAA    OUT
        RTS

        ORG     $21440
BYTE_SWAP:
        LDD     IN
        PSHA
        PSHB
        PULA                    ;old B
        PULB                    ;old A
        STD     OUT
        RTS

        ORG     $21480
BYTES_WORD:
        LDD     IN
        PSHB                    ;low byte at the higher address
        PSHA
        CLRD
        PULM    D
        STD     OUT
        RTS

        ORG     $214C0
WORD_BYTES:
        LDD     IN
        PSHM    D
        CLRD
        PULA                    ;high byte is at the lower address
        PULB
        STD     OUT
        RTS

        ORG     $21500
WORD_BYTE_WORD:
        LDD     IN
        PSHM    D
        LDAA    IN+2
        PSHA
        CLRD
        PULA
        STAA    OUT+2
        PULM    D
        STD     OUT
        RTS

        ORG     $21540
SAVE_LOOP:
        CLRD
        STD     OUT
        LDAA    IN              ;call TICK this many times
SL_TOP: PSHA
        JSR     TICK
        PULA
        DECA
        BNE     SL_TOP
        RTS

* ---- Stack reached through an index register ----

        ORG     $21600
TSX_READ:
        LDD     IN
        PSHM    D
        CLRD
        TSX                     ;IX = last stacked word
        LDD     0,X
        AIS     #2
        STD     OUT
        RTS

        ORG     $21640
TSY_READ:
        LDD     IN
        PSHM    D
        CLRD
        TSY
        LDD     0,Y
        AIS     #2
        STD     OUT
        RTS

        ORG     $21680
TSZ_READ:
        LDD     IN
        PSHM    D
        CLRD
        TSZ
        LDD     0,Z
        AIS     #2
        STD     OUT
        RTS

        ORG     $216C0
TSX_WRITE:
        AIS     #-2
        TSX
        LDD     IN
        STD     0,X
        CLRD
        PULM    D               ;reads what 0,X wrote
        STD     OUT
        RTS

        ORG     $21700
TSX_LOCAL:
        AIS     #-4
        TSX
        LDD     IN
        STD     2,X
        CLRD
        LDD     2,X             ;same address through the same register
        STD     OUT
        AIS     #4
        RTS

        ORG     $21740
TXS_UNWIND:
        LDD     IN
        PSHM    D
        TSX
        AIS     #-8
        TXS                     ;drops the 8 bytes again
        CLRD
        PULM    D
        STD     OUT
        RTS

* ---- Arguments on the stack ----

        ORG     $21800
ARG_WORD:
        LDD     IN
        PSHM    D
        JSR     WORDARG
        AIS     #2
        RTS

        ORG     $21840
ARG_BYTE:
        LDAA    IN
        PSHA
        JSR     BYTEARG
        AIS     #1
        RTS

        ORG     $21880
ARG_TWO:
        LDD     IN
        PSHM    D
        LDD     IN+2
        PSHM    D
        JSR     TWOARGS
        AIS     #4
        RTS

* ---- Changed return path ----

        ORG     $218C0
SKIP_REST:
        LDD     IN
        STD     OUT
        JSR     SKIPRET
        LDD     #$5555          ;never reached
        STD     OUT
        RTS

* ---- Multiply and divide ----

        ORG     $21900
ROUND_FMULS:
        LDE     IN
        LDD     IN+2
        FMULS
        ADCE    #0              ;round the high word
        STE     OUT
        RTS

        ORG     $21940
MUL_DIV:
        LDE     IN
        LDD     IN+2
        EMUL
        LDX     IN+4
        EDIV
        STX     OUT
        STD     OUT+2
        RTS

* ---- 64 KB bank crossing ----

        ORG     $21A00
BANK_EXT_Z:
        LDAB    #0              ;after the MC68HC16ZUM E.2.2.1 example:
        TBZK                    ;the same byte as 1:0000 and as 0:FFFE + 2
        LDZ     #$FFFE
        LDAB    #1
        TBEK
        LDAA    #$5A
        STAA    $0000           ;extended
        LDAA    2,Z             ;indexed: reads it back
        COMA
        STAA    $0001           ;extended
        LDAB    3,Z
        STAB    $0002
        RTS

        ORG     $21A40
BANK_X_UP:
        LDAB    #2
        TBXK
        LDX     #$FFFE
        LDAA    IN
        STAA    4,X             ;3:0002
        RTS

        ORG     $21A80
BANK_X_DOWN:
        LDAB    #3
        TBXK
        LDX     #$0002
        LDAA    IN
        STAA    -4,X            ;2:FFFE
        RTS

        ORG     $21AC0
BANK_TBEK:
        LDAA    IN
        LDAB    #1
        TBEK
        STAA    $0003           ;1:0003
        RTS

* ---- String walk, after the subroutine structure of MC68HC16ZUM E.2.3.1 ----

        ORG     $21B00
SUM_STR:
        CLRD
        STD     OUT
        LDAB    #2
        TBXK
        LDX     #TEXT
SS_TOP: LDAB    0,X
        BEQ     SS_END
        JSR     ADDCH
        AIX     #1
        BRA     SS_TOP
SS_END: RTS

        ORG     $21B40
TEXT:
        FCC     'CPU16'
        FCB     0
        END
