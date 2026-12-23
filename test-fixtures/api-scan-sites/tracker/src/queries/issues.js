import { gql } from '../lib/graphql.js';

export const person = gql`
  fragment Person on Member {
    id
    name
    color
  }
`;
export const issueCard = gql`
  fragment IssueCard on Issue {
    id
    title
    team
    state
    priority
    estimate
    cycle
    updatedAt
    commentCount
    labels
    assignee { ...Person }
  }
  ${person}
`;
export const BOARD = gql`
  query Board($team: ID!, $filter: IssueFilter) {
    board(team: $team, filter: $filter) {
      team
      columns {
        state
        issues { ...IssueCard }
      }
    }
  }
  ${issueCard}
`;
export const ISSUE_LIST = gql`
  query IssueList($team: ID, $filter: IssueFilter, $first: Int!, $after: String) {
    issues(team: $team, filter: $filter, first: $first, after: $after) {
      totalCount
      groups { state count }
      nodes { ...IssueCard }
      pageInfo { hasNextPage endCursor }
    }
  }
  ${issueCard}
`;
export const ISSUE = gql`
  query Issue($id: ID!) {
    issue(id: $id) {
      ...IssueCard
      description
      createdAt
      creator { ...Person }
      comments { id body createdAt author { ...Person } }
      activity { id kind to at actor { ...Person } }
    }
  }
  ${issueCard}
`;
export const ADD_COMMENT = gql`
  mutation AddComment($issue: ID!, $body: String!) {
    addComment(issue: $issue, body: $body) {
      comment { id body createdAt author { ...Person } }
    }
  }
  ${person}
`;
export const MERGE_ISSUES = gql`
  mutation MergeIssues($into: ID!, $ids: [ID!]!) {
    mergeIssues(into: $into, ids: $ids) {
      issue { ...IssueCard }
    }
  }
  ${issueCard}
`;
export const SEARCH_ISSUES = gql`
  query SearchIssues($text: String!, $first: Int!) {
    searchIssues(text: $text, first: $first) { ...IssueCard }
  }
  ${issueCard}
`;
export const EXPORT_ISSUES = gql`
  query ExportIssues($team: ID, $filter: IssueFilter) {
    exportIssues(team: $team, filter: $filter) {
      filename
      rows
      content
    }
  }
`;
