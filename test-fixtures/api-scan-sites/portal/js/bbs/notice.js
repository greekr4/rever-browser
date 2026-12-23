/**
 * 공지사항
 * 2013.04.02  전산정보과  최초 작성
 */

/* 페이지 이동 */
function fn_linkPage(pageNo) {
	var frm = document.searchForm;
	frm.pageIndex.value = pageNo;
	frm.action = "/bbs/noticeList.do";
	frm.submit();
}

/* 검색 */
function fn_search() {
	fn_linkPage(1);
}

/* 첨부파일 내려받기 */
function fn_downFile(atchFileId, fileSn) {
	location.href = "/cmm/fileDown.do?atchFileId=" + atchFileId + "&fileSn=" + fileSn;
}
